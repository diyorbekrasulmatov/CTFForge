"""Deterministic file analyzer: hashes, magic/mismatch, entropy, strings/IOCs, metadata, embedded data, archive safety, and category suggestions."""

from __future__ import annotations

import hashlib
import io
import json
import math
import re
import stat
import string
import struct
import time
import zipfile
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import Any

import magic
from PIL import GifImagePlugin, Image

from engines.flags import (
    compile_safe_flag_regex,
    extract_custom_literal_prefixes,
    extract_flag_candidates,
    redact_flags_in_structure,
    redact_flags_in_text,
)
from runner.executor import INCOMPLETE_TERMINATION_NOTICE, TRUNCATED_LINE_NOTICE, run_tool_job

# Guard Pillow against decompression bombs (16 MP pixel limit)
Image.MAX_IMAGE_PIXELS = 16_000_000

_INTERNAL_SIGNATURES: tuple[tuple[bytes, str, tuple[str, ...]], ...] = (
    (b"\x89PNG\r\n\x1a\n", "png", (".png",)),
    (b"\xff\xd8\xff", "jpeg", (".jpg", ".jpeg")),
    (b"GIF87a", "gif", (".gif",)),
    (b"GIF89a", "gif", (".gif",)),
    (b"BM", "bmp", (".bmp",)),
    (b"%PDF-", "pdf", (".pdf",)),
    (b"PK\x03\x04", "zip", (".zip", ".docx", ".xlsx", ".pptx", ".jar", ".apk")),
    (b"Rar!\x1a\x07", "rar", (".rar",)),
    (b"7z\xbc\xaf\x27\x1c", "7z", (".7z",)),
    (b"\x1f\x8b\x08", "gzip", (".gz", ".tgz")),
    (b"BZh", "bzip2", (".bz2",)),
    (b"\xfd7zXZ\x00", "xz", (".xz",)),
    (b"\x7fELF", "elf", ("", ".elf", ".so", ".bin", ".out")),
    (b"MZ", "pe", (".exe", ".dll", ".sys")),
    (b"\xcf\xfa\xed\xfe", "macho", ("", ".dylib")),
    (b"\xce\xfa\xed\xfe", "macho", ("", ".dylib")),
    (b"\xfe\xed\xfa\xcf", "macho", ("", ".dylib")),
    (b"\xd4\xc3\xb2\xa1", "pcap", (".pcap",)),
    (b"\xa1\xb2\xc3\xd4", "pcap", (".pcap",)),
    (b"\x0a\x0d\x0d\x0a", "pcapng", (".pcapng",)),
    (b"SQLite format 3\x00", "sqlite", (".db", ".sqlite", ".sqlite3")),
    (b"RIFF", "wav", (".wav", ".avi")),
    (b"ID3", "mp3", (".mp3",)),
)

_EMBEDDED_SIGS: tuple[tuple[bytes, str], ...] = (
    (b"\x89PNG\r\n\x1a\n", "PNG image"),
    (b"\xff\xd8\xff\xe0", "JPEG image"),
    (b"\xff\xd8\xff\xe1", "JPEG EXIF image"),
    (b"PK\x03\x04", "ZIP archive"),
    (b"\x1f\x8b\x08", "GZIP compressed data"),
    (b"%PDF-", "PDF document"),
    (b"\x7fELF", "ELF binary"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip archive"),
    (b"Rar!\x1a\x07", "RAR archive"),
    (b"SQLite format 3\x00", "SQLite 3 database"),
)

_ASCII_STR_RE = re.compile(rb"[\t -~]{4,}")
_UTF16LE_STR_RE = re.compile(rb"(?:[\t -~]\x00){4,}")
_MAX_STRINGS_SCAN_BYTES = 2_000_000
_ASCII_BOUNDARY_OVERLAP = 4096
_UTF16LE_BOUNDARY_OVERLAP = 8192
_MAX_METADATA_KEY_CHARS = 4096
_MAX_METADATA_RAW_CHARS = 65_536
MAX_PILLOW_METADATA_ENTRIES = 64
MAX_PILLOW_METADATA_AGGREGATE_CHARS = 16_384
MAX_PILLOW_METADATA_VALUE_CHARS = 300
_MAX_PILLOW_NESTED_DEPTH = 4
_MAX_PILLOW_NESTED_NODES = 32
_MAX_PILLOW_NESTED_STR_CHARS = 1024
_MAX_PILLOW_NUMERIC_BITS = 425
_MAX_IOC_URL_LEN = 256
_MAX_IOC_HEX_LEN = 256
_MAX_IOC_B64_LEN = 256
_MAX_IOC_JWT_LEN = 512
_MAX_IOC_GENERAL_LEN = 256
_MAX_IOC_AGGREGATE_CHARS = 16_384
_MAX_META_STRUCT_DEPTH = 32
_MAX_META_STRUCT_NODES = 50_000
_SAFE_STANDARD_EXIFTOOL_KEYS = frozenset(
    {
        "sourcefile",
        "exiftoolversion",
        "filename",
        "directory",
        "filesize",
        "filemodifydate",
        "fileaccessdate",
        "fileinodechangedate",
        "filepermissions",
        "filetype",
        "filetypeextension",
        "mimetype",
        "warning",
        "error",
        "imagewidth",
        "imageheight",
        "imagesize",
        "megapixels",
        "bitdepth",
        "colortype",
        "compression",
        "filter",
        "interlace",
        "gamma",
        "srgbrendering",
        "pixelsperunitx",
        "pixelsperunity",
        "pixelunits",
        "backgroundcolor",
        "transparency",
        "palette",
        "significantbits",
        "whitepointx",
        "whitepointy",
        "redx",
        "redy",
        "greenx",
        "greeny",
        "bluex",
        "bluey",
        "encodingprocess",
        "bitspersample",
        "colorcomponents",
        "ycbcrsubsampling",
        "jfifversion",
        "resolutionunit",
        "xresolution",
        "yresolution",
        "exifbyteorder",
        "make",
        "model",
        "orientation",
        "software",
        "modifydate",
        "createdate",
        "datetimeoriginal",
        "artist",
        "copyright",
        "colorspace",
        "exifimagewidth",
        "exifimageheight",
        "gifversion",
        "hascolormap",
        "colorresolutiondepth",
        "bitsperpixel",
        "backgroundcolorindex",
        "animationiterations",
        "framecount",
        "duration",
        "profiledescription",
        "profileclass",
        "colorspacedata",
        "profileconnectionspace",
        "profiledatetime",
        "profilefilesignature",
        "primaryplatform",
        "cmmflags",
        "devicemanufacturer",
        "devicemodel",
        "deviceattributes",
        "renderingintent",
        "connectionspaceilluminant",
        "profilecreator",
        "profileid",
        "profilecopyright",
        "mediablackpoint",
        "mediawhitepoint",
        "redmatrixcolumn",
        "greenmatrixcolumn",
        "bluematrixcolumn",
        "redtrc",
        "greentrc",
        "bluetrc",
        "chromaticadaptation",
        "deviceclass",
        "comment",
        "author",
        "title",
        "description",
        "creator",
        "subject",
        "keywords",
        "creationtime",
        "disclaimer",
        "source",
        "producer",
        "pdfversion",
        "linearized",
        "pagecount",
        "taggedpdf",
        "xmptoolkit",
        "format",
        "language",
        "publisher",
        "rights",
        "flags",
        "flagged",
        "metadatadate",
        "samplerate",
        "audiochannels",
        "channelmode",
        "mpegaudioversion",
        "audiolayer",
        "audiobitrate",
        "encoder",
        "track",
        "album",
        "genre",
        "year",
        "codec",
        "framerate",
        "avgbitrate",
        "ziprequiredversion",
        "zipbitflag",
        "zipcompression",
        "zipmodifydate",
        "zipcrc",
        "zipcompressedsize",
        "zipuncompressedsize",
        "zipfilename",
    }
)
_SAFE_EXIFTOOL_FAMILY0_GROUPS = frozenset(
    {
        "AAC",
        "AFCP",
        "AIFF",
        "APE",
        "APP0",
        "APP1",
        "APP10",
        "APP11",
        "APP12",
        "APP13",
        "APP14",
        "APP15",
        "APP2",
        "APP3",
        "APP4",
        "APP5",
        "APP6",
        "APP7",
        "APP8",
        "APP9",
        "ASF",
        "Audible",
        "Canon",
        "CanonVRD",
        "Composite",
        "DICOM",
        "DjVu",
        "DNG",
        "Ducky",
        "DV",
        "EXE",
        "EXIF",
        "ExifTool",
        "File",
        "FITS",
        "FLAC",
        "Flash",
        "FlashPix",
        "FLIR",
        "Font",
        "FotoStation",
        "GeoTiff",
        "GIF",
        "GIMP",
        "GM",
        "GoPro",
        "H264",
        "HTML",
        "ICC_Profile",
        "ID3",
        "IPTC",
        "ISO",
        "ITC",
        "JFIF",
        "JPEG",
        "Jpeg2000",
        "JSON",
        "JUMBF",
        "Kandao",
        "Leaf",
        "LNK",
        "Lytro",
        "M2TS",
        "MakerNotes",
        "Matroska",
        "Meta",
        "MIE",
        "MIFF",
        "MISB",
        "MNG",
        "MOI",
        "MPC",
        "MPEG",
        "MPF",
        "MXF",
        "Ogg",
        "OpenEXR",
        "Opus",
        "Palm",
        "PanasonicRaw",
        "Parrot",
        "PDF",
        "PhotoCD",
        "PhotoMechanic",
        "Photoshop",
        "PICT",
        "PLIST",
        "PNG",
        "PostScript",
        "PrintIM",
        "Protobuf",
        "PSP",
        "QuickTime",
        "Radiance",
        "RAF",
        "Rawzor",
        "Real",
        "Red",
        "RIFF",
        "RSRC",
        "RTF",
        "SigmaRaw",
        "Sony",
        "Stim",
        "SVG",
        "Theora",
        "Torrent",
        "Trailer",
        "VCard",
        "Vorbis",
        "WTV",
        "XML",
        "XMP",
        "ZIP",
    }
)
_EXIFTOOL_DIAGNOSTIC_KEYS = frozenset({"warning", "error"})
_MAX_EXIFTOOL_DIAGNOSTIC_LINE_CHARS = 512
_MAX_EXIFTOOL_DIAGNOSTIC_LINES = 200
_SAFE_EXIFTOOL_DIAGNOSTICS = frozenset(
    {
        "[minor] Text/EXIF chunk(s) found after PNG IDAT (may be ignored by some readers)",
        "[minor] Text/EXIF chunk(s) found after PNG IDAT",
        "[minor] Trailer data after PNG IEND chunk",
        "Error inflating iCCP",
        "File is empty",
        "Unknown file type",
        "Invalid HTML data",
        "Invalid xref table",
        "File format error",
        "JPEG format error",
        "Truncated PNG image",
        "Truncated JPEG image",
        "Truncated GIF image",
        "Premature end of JPEG file",
        "Invalid PNG image",
        "Invalid GIF file",
        "Invalid PDF file",
        "Invalid ZIP file",
        "Error reading file",
        "End of processing at large atom (LargeFileSupport not enabled)",
    }
)
_EXIFTOOL_NORMALIZED_DEFAULT_FLAG_RE = re.compile(
    r"^(?:tag[_-]*)?(?:CTF|FLAG|HTB|THM|picoCTF|21F|DUCTF|CSAW|UIUCTF)[A-Za-z0-9_\-]{3,160}$",
    re.IGNORECASE,
)
_EXIFTOOL_KEY_NORM_RE = re.compile(r"[^A-Za-z0-9_-]+")
_EXIFTOOL_ALNUM_NORM_RE = re.compile(r"[^a-z0-9]+")
_REDACTED_METADATA_KEY = "[REDACTED_METADATA_KEY]"
EXIFTOOL_JSON_WITHHELD_NOTICE = "[exiftool json output withheld: incomplete or unparseable output]\n"
EXIFTOOL_LINE_WITHHELD_NOTICE = "[exiftool output line withheld: unrecognized format]"
EXIFTOOL_STDERR_WITHHELD_NOTICE = "[exiftool stderr line withheld]"
_EXIFTOOL_TABLE_LINE_RE = re.compile(r"^(\[[A-Za-z0-9_.\-]{1,32}\])(\s+)([^:\r\n]+?)\s*:\s?(.*)$")
_EXIFTOOL_BENIGN_SUMMARY_RE = re.compile(
    r"^\s*(?:\d+\s+(?:image\s+)?files?\s+(?:read|updated|created|unchanged)|=+\s+\./target_artifact)\s*$"
)
_EXIFTOOL_ALREADY_WITHHELD_NOTICES = frozenset(
    {
        TRUNCATED_LINE_NOTICE.strip(),
        INCOMPLETE_TERMINATION_NOTICE.strip(),
        EXIFTOOL_JSON_WITHHELD_NOTICE.strip(),
        EXIFTOOL_LINE_WITHHELD_NOTICE,
        EXIFTOOL_STDERR_WITHHELD_NOTICE,
        "[line withheld: exceeded 262144-byte SSE safety buffer]",
    }
)
_URL_RE = re.compile(r"https?://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]{4,200}")
_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b")
_EMAIL_RE = re.compile(
    r"\b[A-Za-z0-9_%+\-](?:[A-Za-z0-9._%+\-]{0,62}[A-Za-z0-9_%+\-])?"
    r"@(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.){1,9}[A-Za-z]{2,24}\b"
)
_EMAIL_LOCAL_CHARS = frozenset(string.ascii_letters + string.digits + "._%+-")
_EMAIL_DOMAIN_CHARS = frozenset(string.ascii_letters + string.digits + ".-")
_MAX_EMAIL_LOCAL_LEN = 64
_MAX_EMAIL_DOMAIN_LEN = 253
_MAX_EMAIL_LABEL_LEN = 63
_MAX_EMAIL_LABELS = 10
_MIN_EMAIL_TLD_LEN = 2
_MAX_EMAIL_TLD_LEN = 24
_MAX_EMAIL_AT_CANDIDATES = 10_000
_PATH_RE = re.compile(r"(?:^|\s)(/(?:etc|home|var|tmp|opt|usr|root|flag)[A-Za-z0-9_.\-/]{1,120})")
_PEM_RE = re.compile(r"-----BEGIN [A-Z0-9 ]{3,40}-----")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_\-]{6,}\.eyJ[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]*")
_B64_RE = re.compile(r"\b(?:[A-Za-z0-9+/]{16,}={0,2})\b")
_HEX_RE = re.compile(r"\b(?:[0-9a-fA-F]{16,})\b")


def _shannon_from_counts(counts: Counter[int], total: int) -> float:
    if total <= 0:
        return 0.0
    ent = 0.0
    for count in counts.values():
        p = count / total
        ent -= p * math.log2(p)
    return round(ent, 4)


def shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy in bits per byte [0.0, 8.0]."""
    if not data:
        return 0.0
    return _shannon_from_counts(Counter(data), len(data))


def _is_valid_email_candidate(local: str, domain: str) -> bool:
    if not local or not domain:
        return False
    if local[0] == "." or local[-1] == "." or ".." in local:
        return False
    if domain[0] == "." or domain[-1] == "." or ".." in domain:
        return False
    labels = domain.split(".")
    if len(labels) < 2 or len(labels) > _MAX_EMAIL_LABELS:
        return False
    for lbl in labels:
        if not (1 <= len(lbl) <= _MAX_EMAIL_LABEL_LEN):
            return False
        if not (lbl[0].isascii() and lbl[0].isalnum() and lbl[-1].isascii() and lbl[-1].isalnum()):
            return False
    tld = labels[-1]
    return tld.isascii() and tld.isalpha() and _MIN_EMAIL_TLD_LEN <= len(tld) <= _MAX_EMAIL_TLD_LEN


def _extract_emails_bounded(
    text: str,
    *,
    limit: int = 30,
    max_item_len: int = _MAX_IOC_GENERAL_LEN,
    aggregate_chars: int = 0,
    max_aggregate_chars: int = _MAX_IOC_AGGREGATE_CHARS,
    max_candidates: int = _MAX_EMAIL_AT_CANDIDATES,
) -> tuple[list[str], int, int, int, int, bool]:
    """Deterministically extract email IOCs in strictly O(N) time with a candidate budget."""
    items: list[str] = []
    seen_set: set[str] = set()
    oversized = 0
    budget_exceeded = 0
    inspected_candidates = 0
    candidate_cap_reached = False
    n = len(text)
    search_pos = 0

    while True:
        at = text.find("@", search_pos)
        if at == -1:
            break
        if inspected_candidates >= max_candidates:
            candidate_cap_reached = True
            break
        inspected_candidates += 1

        lpos = at
        local_limit = max(0, at - (_MAX_EMAIL_LOCAL_LEN + 1))
        while lpos > local_limit and text[lpos - 1] in _EMAIL_LOCAL_CHARS:
            lpos -= 1
        local_oversized = (at - lpos) > _MAX_EMAIL_LOCAL_LEN

        rpos = at + 1
        dom_limit = min(n, at + 1 + _MAX_EMAIL_DOMAIN_LEN + 1)
        while rpos < dom_limit and text[rpos] in _EMAIL_DOMAIN_CHARS:
            rpos += 1
        dom_oversized = (rpos - (at + 1)) > _MAX_EMAIL_DOMAIN_LEN

        search_pos = max(at + 1, rpos)

        if local_oversized or dom_oversized:
            oversized += 1
            continue

        if lpos > 0 and text[lpos - 1].isalnum():
            continue

        local = text[lpos:at]
        domain = text[at + 1 : rpos]
        if domain.endswith(".") and not domain.endswith(".."):
            domain = domain[:-1]
            dom_end = at + 1 + len(domain)
        else:
            dom_end = rpos
            if rpos < n and (text[rpos] == "_" or text[rpos].isalnum()):
                continue

        if dom_end <= at + 1:
            continue
        if not _is_valid_email_candidate(local, domain):
            continue

        val = f"{local}@{domain}"
        if len(val) > max_item_len:
            oversized += 1
            continue
        if val in seen_set:
            continue
        if aggregate_chars + len(val) > max_aggregate_chars:
            budget_exceeded += 1
            break
        seen_set.add(val)
        items.append(val)
        aggregate_chars += len(val)
        if len(items) >= limit:
            break

    return (
        items,
        oversized,
        budget_exceeded,
        aggregate_chars,
        inspected_candidates,
        candidate_cap_reached,
    )


def _stream_hashes_and_entropy(
    blob_path: Path, max_blocks: int = 48
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Stream blob hashes and block entropy in bounded chunks without full-file RAM buffering."""
    md5_h = hashlib.md5()
    sha1_h = hashlib.sha1()
    sha256_h = hashlib.sha256()
    overall_counts: Counter[int] = Counter()
    total_size = 0

    with open(blob_path, "rb") as fh:
        while True:
            chunk = fh.read(256 * 1024)
            if not chunk:
                break
            total_size += len(chunk)
            md5_h.update(chunk)
            sha1_h.update(chunk)
            sha256_h.update(chunk)
            overall_counts.update(chunk)

    hashes = {
        "md5": md5_h.hexdigest(),
        "sha1": sha1_h.hexdigest(),
        "sha256": sha256_h.hexdigest(),
        "size_bytes": total_size,
    }
    overall = _shannon_from_counts(overall_counts, total_size)
    if total_size == 0:
        return hashes, {"overall": 0.0, "high_entropy": False, "block_size": 0, "blocks": []}

    block_size = max(256, math.ceil(total_size / max_blocks))
    blocks: list[dict[str, Any]] = []
    offset = 0
    idx = 0
    with open(blob_path, "rb") as fh:
        while offset < total_size:
            remaining = block_size
            block_counts: Counter[int] = Counter()
            block_len = 0
            while remaining > 0:
                piece = fh.read(min(remaining, 256 * 1024))
                if not piece:
                    break
                block_counts.update(piece)
                block_len += len(piece)
                remaining -= len(piece)
            if block_len == 0:
                break
            blocks.append(
                {
                    "index": idx,
                    "offset": offset,
                    "size": block_len,
                    "entropy": _shannon_from_counts(block_counts, block_len),
                }
            )
            offset += block_len
            idx += 1

    entropy_info = {
        "overall": overall,
        "high_entropy": overall >= 7.2,
        "block_size": block_size,
        "blocks": blocks,
    }
    return hashes, entropy_info


def compute_entropy_profile(data: bytes, max_blocks: int = 48) -> dict[str, Any]:
    """Compute overall entropy and bounded block-by-block profile."""
    overall = shannon_entropy(data)
    if not data:
        return {"overall": 0.0, "high_entropy": False, "block_size": 0, "blocks": []}

    block_size = max(256, math.ceil(len(data) / max_blocks))
    blocks: list[dict[str, Any]] = []
    for idx, off in enumerate(range(0, len(data), block_size)):
        chunk = data[off : off + block_size]
        blocks.append(
            {
                "index": idx,
                "offset": off,
                "size": len(chunk),
                "entropy": shannon_entropy(chunk),
            }
        )
    return {
        "overall": overall,
        "high_entropy": overall >= 7.2,
        "block_size": block_size,
        "blocks": blocks,
    }


def detect_file_type_and_mismatch(
    data: bytes,
    original_filename: str,
) -> dict[str, Any]:
    """Detect magic type via libmagic and internal signatures, checking extension mismatch."""
    head = data[:8192]
    try:
        libmagic_mime = magic.from_buffer(head, mime=True) or "application/octet-stream"
        libmagic_desc = magic.from_buffer(head, mime=False) or "data"
    except Exception:
        libmagic_mime = "application/octet-stream"
        libmagic_desc = "data"

    detected_kind = "unknown"
    expected_exts: tuple[str, ...] = ()

    # Specific checks first (OOXML/Compressed Archives/TAR/WAV/PYC)
    # Check compressed archive magic BEFORE offset-257 'ustar' so crafted GZIP/BZ2/XZ/ZSTD
    # headers containing 'ustar' at byte 257 cannot be misclassified as raw TAR (FINAL-AUDIT-01).
    if data[:4] == b"PK\x03\x04":
        if b"word/" in data[:4096] or b"xl/" in data[:4096] or b"ppt/" in data[:4096]:
            detected_kind = "ooxml"
            expected_exts = (".docx", ".xlsx", ".pptx", ".zip")
        else:
            detected_kind = "zip"
            expected_exts = (".zip", ".jar", ".apk", ".docx", ".xlsx")
    elif data.startswith(b"\x1f\x8b\x08"):
        detected_kind = "gzip"
        expected_exts = (".gz", ".tgz")
    elif data.startswith(b"BZh"):
        detected_kind = "bzip2"
        expected_exts = (".bz2", ".tbz2")
    elif data.startswith(b"\xfd7zXZ\x00"):
        detected_kind = "xz"
        expected_exts = (".xz", ".txz")
    elif data.startswith(b"\x28\xb5\x2f\xfd"):
        detected_kind = "zstd"
        expected_exts = (".zst", ".tzst")
    elif data.startswith(b"Rar!\x1a\x07"):
        detected_kind = "rar"
        expected_exts = (".rar",)
    elif data.startswith(b"7z\xbc\xaf\x27\x1c"):
        detected_kind = "7z"
        expected_exts = (".7z",)
    elif len(data) > 265 and data[257:262] == b"ustar":
        detected_kind = "tar"
        expected_exts = (".tar",)
    elif data[:4] == b"RIFF" and data[8:12] == b"WAVE":
        detected_kind = "wav"
        expected_exts = (".wav",)
    elif len(data) >= 16 and data[2:4] == b"\r\n" and data[0:2] in (
        b"\xa7\x0d",
        b"\xcb\x0d",
        b"\xee\x0c",
        b"\xf3\x0c",
    ):
        detected_kind = "pyc"
        expected_exts = (".pyc",)
    else:
        for sig, kind, exts in _INTERNAL_SIGNATURES:
            if data.startswith(sig):
                detected_kind = kind
                expected_exts = exts
                break

    if detected_kind == "unknown" and libmagic_mime.startswith("text/"):
        detected_kind = "text"
        expected_exts = (".txt", ".md", ".py", ".c", ".js", ".json", ".yaml", ".yml", ".html", ".csv", "")

    ext = Path(original_filename).suffix.lower()
    mismatch = False
    mismatch_reason = ""
    if detected_kind != "unknown" and ext and expected_exts and ext not in expected_exts:
        mismatch = True
        mismatch_reason = f"Filename extension '{ext}' does not match detected format '{detected_kind}'"

    return {
        "detected_kind": detected_kind,
        "libmagic_mime": libmagic_mime,
        "libmagic_description": libmagic_desc,
        "extension": ext,
        "extension_mismatch": mismatch,
        "mismatch_reason": mismatch_reason,
    }


def extract_strings_and_iocs(
    data: bytes,
    *,
    flag_regex: str | None = None,
    compiled_flag_regex: re.Pattern[str] | None = None,
    max_strings: int = 200,
    total_size: int | None = None,
) -> dict[str, Any]:
    """Extract ASCII/UTF-16LE strings (single regex compile per run), bounded IOCs, and fail-closed cuts."""
    actual_total = total_size if total_size is not None else len(data)
    from engines.forensics.redaction import find_cross_run_flag_spans, scrub_cross_run_flag_overlap
    resolved_custom = (
        compiled_flag_regex
        if compiled_flag_regex is not None
        else (compile_safe_flag_regex(flag_regex) if flag_regex and flag_regex.strip() else None)
    )
    entries: list[dict[str, Any]] = []
    redacted_chunks: list[str] = []
    flag_candidates: list[str] = []
    flag_seen: set[str] = set()
    total_extracted = 0
    omitted_incomplete_runs = 0

    def _extract_runs(
        pattern: re.Pattern[bytes],
        encoding: str,
        codec: str,
        overlap_bytes: int,
        preview_max_chars: int = 256,
    ) -> None:
        nonlocal total_extracted, omitted_incomplete_runs
        window_limit = _MAX_STRINGS_SCAN_BYTES + overlap_bytes
        scan_window = data[:window_limit]
        has_more_bytes = actual_total > len(scan_window)
        tail_guard = 1 if encoding == "utf-16le" else 0
        stride = 2 if encoding == "utf-16le" else 1
        cross_spans, cross_cands = find_cross_run_flag_spans(
            scan_window,
            compiled_custom=resolved_custom,
            trailing_truncated=has_more_bytes,
        )
        for cand in cross_cands:
            if len(flag_candidates) >= 50:
                break
            if cand not in flag_seen:
                flag_seen.add(cand)
                flag_candidates.append(cand)

        raw_runs: list[str] = []
        entry_meta: list[tuple[int, int, str]] = []
        remaining_slots = max(0, max_strings - len(entries))

        for match in pattern.finditer(scan_window):
            if match.start() >= _MAX_STRINGS_SCAN_BYTES:
                break
            was_cut = has_more_bytes and (match.end() >= len(scan_window) - tail_guard)
            if was_cut:
                # Fail closed: never slice/persist an incomplete run touching the scan ceiling.
                omitted_incomplete_runs += 1
                continue

            raw_s = match.group(0).decode(codec, errors="ignore")
            if cross_spans:
                raw_s = scrub_cross_run_flag_overlap(
                    raw_s,
                    match_start=match.start(),
                    match_end=match.end(),
                    cross_spans=cross_spans,
                    stride=stride,
                )
            run_idx = len(raw_runs)
            raw_runs.append(raw_s)
            if len(entry_meta) < remaining_slots:
                off = match.start()
                entry_meta.append((run_idx, off, f"0x{off:x}"))

        if not raw_runs:
            return

        total_extracted += len(raw_runs)
        # All matched bytes are printable [ -~] without '\n', and allowed regexes never span '\n'.
        # Redacting the joined buffer runs the compiled regexes once per encoding instead of per string.
        joined_raw = "\n".join(raw_runs)
        joined_red = redact_flags_in_text(joined_raw, compiled_custom=resolved_custom)
        red_runs = joined_red.split("\n")
        if len(red_runs) != len(raw_runs):
            # A fail-closed aggregate mask must never trigger a per-run retry.
            red_runs = ["***REDACTED***"] * len(raw_runs)
            joined_red = "\n".join(red_runs)

        redacted_chunks.append(joined_red)
        for run_idx, off, off_hex in entry_meta:
            entries.append(
                {
                    "encoding": encoding,
                    "offset": off,
                    "offset_hex": off_hex,
                    "value": red_runs[run_idx][:preview_max_chars],
                }
            )

        if len(flag_candidates) < 50:
            for cand in extract_flag_candidates(
                joined_raw, compiled_custom=resolved_custom, limit=50 - len(flag_candidates)
            ):
                if cand not in flag_seen:
                    flag_seen.add(cand)
                    flag_candidates.append(cand)
                    if len(flag_candidates) >= 50:
                        break

    _extract_runs(_ASCII_STR_RE, "ascii", "ascii", _ASCII_BOUNDARY_OVERLAP)
    _extract_runs(_UTF16LE_STR_RE, "utf-16le", "utf-16-le", _UTF16LE_BOUNDARY_OVERLAP)

    joined_redacted = "\n".join(redacted_chunks)
    omitted_oversized = 0
    omitted_budget = 0
    aggregate_chars = 0

    def _uniq(pattern: re.Pattern[str], *, limit: int = 30, max_item_len: int = _MAX_IOC_GENERAL_LEN) -> list[str]:
        nonlocal omitted_oversized, omitted_budget, aggregate_chars
        items: list[str] = []
        seen_set: set[str] = set()
        for m in pattern.finditer(joined_redacted):
            val = m.group(1) if m.lastindex else m.group(0)
            val = val.strip()
            if not val:
                continue
            if len(val) > max_item_len:
                omitted_oversized += 1
                continue
            if val in seen_set:
                continue
            if aggregate_chars + len(val) > _MAX_IOC_AGGREGATE_CHARS:
                omitted_budget += 1
                break
            seen_set.add(val)
            items.append(val)
            aggregate_chars += len(val)
            if len(items) >= limit:
                break
        return items

    urls = _uniq(_URL_RE, max_item_len=_MAX_IOC_URL_LEN)
    ipv4 = _uniq(_IPV4_RE, max_item_len=_MAX_IOC_GENERAL_LEN)
    (
        emails,
        email_oversized,
        email_budget,
        aggregate_chars,
        email_candidates_inspected,
        email_candidate_cap_reached,
    ) = _extract_emails_bounded(
        joined_redacted,
        limit=30,
        max_item_len=_MAX_IOC_GENERAL_LEN,
        aggregate_chars=aggregate_chars,
        max_aggregate_chars=_MAX_IOC_AGGREGATE_CHARS,
    )
    omitted_oversized += email_oversized
    omitted_budget += email_budget

    iocs = {
        "urls": urls,
        "ipv4": ipv4,
        "emails": emails,
        "paths": _uniq(_PATH_RE, max_item_len=_MAX_IOC_GENERAL_LEN),
        "pem_headers": _uniq(_PEM_RE, max_item_len=_MAX_IOC_GENERAL_LEN),
        "jwts": _uniq(_JWT_RE, max_item_len=_MAX_IOC_JWT_LEN),
        "base64_candidates": _uniq(_B64_RE, limit=15, max_item_len=_MAX_IOC_B64_LEN),
        "hex_candidates": _uniq(_HEX_RE, limit=15, max_item_len=_MAX_IOC_HEX_LEN),
        "flag_candidates": flag_candidates,
    }

    return {
        "total_extracted": total_extracted,
        "scan_truncated": omitted_incomplete_runs > 0,
        "omitted_incomplete_runs": omitted_incomplete_runs,
        "entries": entries,
        "iocs": iocs,
        "iocs_meta": {
            "truncated": (
                omitted_oversized > 0
                or omitted_budget > 0
                or email_candidate_cap_reached
            ),
            "omitted_oversized_count": omitted_oversized,
            "omitted_budget_count": omitted_budget,
            "email_candidates_inspected": email_candidates_inspected,
            "email_candidate_cap_reached": email_candidate_cap_reached,
            "max_email_candidates": _MAX_EMAIL_AT_CANDIDATES,
            "max_hex_len": _MAX_IOC_HEX_LEN,
            "max_base64_len": _MAX_IOC_B64_LEN,
            "max_aggregate_chars": _MAX_IOC_AGGREGATE_CHARS,
        },
    }


def detect_embedded_and_trailing(
    data_or_path: bytes | Path,
    *,
    head_sample: bytes | None = None,
    total_size: int | None = None,
) -> dict[str, Any]:
    """Scan bounded slices for magic headers at non-zero offsets and trailing bytes past EOF markers."""
    if isinstance(data_or_path, Path):
        if head_sample is None:
            with open(data_or_path, "rb") as fh:
                head_sample = fh.read(4_000_000)
        if total_size is None:
            total_size = data_or_path.stat().st_size
        scan_slice = head_sample[:4_000_000]
    else:
        scan_slice = data_or_path[:4_000_000]
        head_sample = data_or_path
        total_size = len(data_or_path)

    embedded_hits: list[dict[str, Any]] = []
    for sig, label in _EMBEDDED_SIGS:
        start = 1
        while len(embedded_hits) < 40:
            idx = scan_slice.find(sig, start)
            if idx == -1:
                break
            embedded_hits.append({"offset": idx, "offset_hex": f"0x{idx:x}", "signature": label})
            start = idx + len(sig)

    trailing: dict[str, Any] | None = None
    if head_sample.startswith(b"\x89PNG\r\n\x1a\n"):
        iend_pos = -1
        if not isinstance(data_or_path, Path) or total_size <= len(head_sample):
            iend_pos = head_sample.find(b"IEND")
        else:
            offset = 0
            overlap = b""
            with open(data_or_path, "rb") as fh:
                while True:
                    chunk = fh.read(1_048_576)
                    if not chunk:
                        break
                    combined = overlap + chunk
                    found = combined.find(b"IEND")
                    if found != -1:
                        iend_pos = offset - len(overlap) + found
                        break
                    offset += len(chunk)
                    overlap = combined[-3:]
        if iend_pos != -1 and iend_pos + 8 < total_size:
            extra = total_size - (iend_pos + 8)
            trailing = {"format": "png", "eof_offset": iend_pos + 8, "trailing_bytes": extra}
    elif head_sample.startswith(b"\xff\xd8\xff"):
        eoi_pos = -1
        if not isinstance(data_or_path, Path) or total_size <= len(head_sample):
            eoi_pos = head_sample.rfind(b"\xff\xd9")
        else:
            tail_read = min(total_size, 2_097_152)
            base_off = total_size - tail_read
            with open(data_or_path, "rb") as fh:
                fh.seek(base_off)
                tail_buf = fh.read(tail_read)
            found = tail_buf.rfind(b"\xff\xd9")
            if found != -1:
                eoi_pos = base_off + found
        if eoi_pos != -1 and eoi_pos + 2 < total_size:
            extra = total_size - (eoi_pos + 2)
            trailing = {"format": "jpeg", "eof_offset": eoi_pos + 2, "trailing_bytes": extra}

    return {"embedded_signatures": embedded_hits, "trailing_data": trailing}


def inspect_archive_safety(source: bytes | Path, detected_kind: str) -> dict[str, Any] | None:
    """Inspect ZIP or TAR metadata safely without extracting files to disk."""
    from engines.forensics.archives import (
        MAX_ENTRY_EXTRACT_BYTES,
        MAX_INSPECT_ENTRIES,
        MAX_SCAN_HEADERS,
        MAX_TOTAL_EXTRACT_BYTES,
        _ArchiveStreamLimitError,
        _RATIO_ENFORCE_THRESHOLD_BYTES,
        _normalize_utf8_text,
        _open_bounded_tar_or_stream,
        detect_archive_format,
        open_streaming_tar,
        validate_archive_member_path,
    )

    deadline = time.monotonic() + 1.5
    if detected_kind in ("gzip", "bzip2", "xz", "zstd"):
        try:
            detected_kind = detect_archive_format(source, deadline=deadline)
        except (OSError, ValueError):
            return None
        if not detected_kind.startswith("tar."):
            return None
    elif detected_kind not in ("zip", "ooxml", "tar"):
        return None

    entries: list[dict[str, Any]] = []
    warnings: list[str] = []
    nested_archives: list[str] = []
    encrypted_count = 0
    zip_slip_paths: list[str] = []
    symlink_paths: list[str] = []
    total_uncompressed = 0
    total_compressed = 0
    suspicious_ratio = False
    total_entry_count = 0
    truncated_scan = False
    max_scan_entries = MAX_SCAN_HEADERS
    max_detail_entries = MAX_INSPECT_ENTRIES

    archive_file_size = (
        source.stat().st_size if isinstance(source, Path) else len(source)
    )
    nested_exts = (".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar")

    if detected_kind in ("zip", "ooxml"):
        from engines.forensics.archives import (
            _ALLOWED_ZIP_COMPRESS_TYPES,
            _check_zip_lzma_dict_size,
            _ratio_exceeded,
            _scan_zip_cd_bounded,
        )

        zip_deadline = deadline
        has_unsupported_comp = False
        try:
            all_infos, total_entry_count, truncated_scan, _cd_budget = _scan_zip_cd_bounded(
                source, max_headers=max_scan_entries, deadline=zip_deadline
            )
            raw_zip_fh: Any = open(source, "rb") if isinstance(source, Path) else io.BytesIO(source)
            try:
                for info in all_infos[:max_scan_entries]:
                    if time.monotonic() >= zip_deadline:
                        truncated_scan = True
                        break
                    name = _normalize_utf8_text(info.filename)
                    is_encrypted = bool(info.flag_bits & 0x41)
                    mode_bits = (info.external_attr >> 16) & 0xFFFF
                    is_symlink = stat.S_ISLNK(mode_bits)
                    is_special = (
                        stat.S_ISFIFO(mode_bits)
                        or stat.S_ISCHR(mode_bits)
                        or stat.S_ISBLK(mode_bits)
                        or stat.S_ISSOCK(mode_bits)
                    )
                    is_traversal = (not info.is_dir()) and (validate_archive_member_path(name) is not None)
                    unsupported_comp = (
                        info.compress_type not in _ALLOWED_ZIP_COMPRESS_TYPES
                        or bool(info.flag_bits & 0x20)
                    )
                    lzma_mem_issue = False
                    if (
                        not info.is_dir()
                        and not is_encrypted
                        and not unsupported_comp
                        and info.compress_type == zipfile.ZIP_LZMA
                    ):
                        lzma_mem_issue = (
                            _check_zip_lzma_dict_size(
                                source if isinstance(source, Path) else None,
                                info,
                                raw_fh=raw_zip_fh,
                            )
                            is not None
                        )
                    if not info.is_dir() and (unsupported_comp or lzma_mem_issue):
                        has_unsupported_comp = True

                    zip_ratio_exceeded = (
                        _ratio_exceeded(info.file_size, info.compress_size)
                        if info.compress_size > 0
                        else (info.file_size > 100)
                    )
                    if (
                        (zip_ratio_exceeded and info.file_size > _RATIO_ENFORCE_THRESHOLD_BYTES)
                        or info.file_size > MAX_ENTRY_EXTRACT_BYTES
                        or lzma_mem_issue
                    ):
                        suspicious_ratio = True

                    if is_encrypted:
                        encrypted_count += 1
                    if is_symlink and len(symlink_paths) < max_detail_entries:
                        symlink_paths.append(name)
                    if is_special and len(warnings) < 50:
                        warnings.append(f"Special file entry detected: {name}")
                    if is_traversal and len(zip_slip_paths) < max_detail_entries:
                        zip_slip_paths.append(name)
                    if name.lower().endswith(nested_exts) and len(nested_archives) < max_detail_entries:
                        nested_archives.append(name)

                    total_uncompressed += info.file_size
                    total_compressed += info.compress_size
                    if len(entries) < max_detail_entries:
                        entries.append(
                            {
                                "name": name,
                                "size_bytes": info.file_size,
                                "compressed_bytes": info.compress_size,
                                "encrypted": is_encrypted,
                                "is_symlink": is_symlink,
                                "is_special": is_special,
                                "is_traversal": is_traversal,
                            }
                        )
            finally:
                raw_zip_fh.close()
        except Exception:
            return {
                "format": detected_kind,
                "error": "Malformed or corrupted ZIP archive",
                "entries": [],
                "warnings": ["Malformed ZIP header"],
            }
        if has_unsupported_comp:
            warnings.append("Unsupported or memory-unbounded ZIP compression method detected")
    else:
        try:
            with _open_bounded_tar_or_stream(
                source, detected_kind, archive_disk_bytes=archive_file_size,
                max_total_bytes=MAX_TOTAL_EXTRACT_BYTES, deadline=deadline,
            ) as guard, open_streaming_tar(guard, deadline) as tf:
                while True:
                    if time.monotonic() >= deadline:
                        truncated_scan = True
                        break
                    member = tf.next()
                    if member is None:
                        break
                    total_entry_count += 1
                    if total_entry_count > max_scan_entries:
                        truncated_scan = True
                        break
                    name = _normalize_utf8_text(member.name)
                    is_symlink = member.issym() or member.islnk()
                    is_special = member.isfifo() or member.ischr() or member.isblk() or member.isdev()
                    is_traversal = (not member.isdir()) and (validate_archive_member_path(name) is not None)
                    if is_symlink and len(symlink_paths) < max_detail_entries:
                        symlink_paths.append(name)
                    if is_special and len(warnings) < 50:
                        warnings.append(f"Special file entry detected: {name}")
                    if is_traversal and len(zip_slip_paths) < max_detail_entries:
                        zip_slip_paths.append(name)
                    if name.lower().endswith(nested_exts) and len(nested_archives) < max_detail_entries:
                        nested_archives.append(name)
                    total_uncompressed += max(0, member.size)
                    if len(entries) < max_detail_entries:
                        entries.append(
                            {
                                "name": name,
                                "size_bytes": member.size,
                                "compressed_bytes": member.size,
                                "encrypted": False,
                                "is_symlink": is_symlink,
                                "is_special": is_special,
                                "is_traversal": is_traversal,
                            }
                        )
                    if member.size > MAX_ENTRY_EXTRACT_BYTES or total_uncompressed > MAX_TOTAL_EXTRACT_BYTES:
                        suspicious_ratio = True
                        truncated_scan = True
                        break
        except _ArchiveStreamLimitError as limit:
            truncated_scan = True
            suspicious_ratio = limit.reason in (
                "rejected_decompression_bomb_ratio", "rejected_total_size_limit",
            )
        except Exception:
            return {
                "format": detected_kind,
                "error": "Malformed or corrupted TAR archive",
                "entries": [],
                "warnings": ["Malformed TAR header"],
            }

    if total_uncompressed > _RATIO_ENFORCE_THRESHOLD_BYTES:
        agg_stream_exceeded = (
            (
                (total_uncompressed > 100 * max(1, total_compressed))
                if total_compressed > 0
                else (total_uncompressed > 100)
            )
            if detected_kind in ("zip", "ooxml")
            else False
        )
        agg_file_exceeded = (
            (total_uncompressed > 100 * max(1, archive_file_size))
            if archive_file_size > 0
            else False
        )
        if agg_stream_exceeded or agg_file_exceeded:
            suspicious_ratio = True

    if truncated_scan:
        warnings.append("Archive inspection stopped at a resource limit. Results are incomplete.")
    excessive_entries = total_entry_count > max_detail_entries
    if excessive_entries:
        count_label = f"{max_scan_entries}+" if truncated_scan else str(total_entry_count)
        warnings.append(
            f"Archive contains {count_label} entries (exceeds {max_detail_entries}-entry inspection limit)"
        )
    if zip_slip_paths:
        warnings.append(f"Zip-slip traversal path detected: {zip_slip_paths[:5]}")
    if symlink_paths:
        warnings.append(f"Symlink entry detected: {symlink_paths[:5]}")
    if suspicious_ratio or total_uncompressed > MAX_TOTAL_EXTRACT_BYTES:
        warnings.append("Potential zip bomb / excessive decompression ratio detected")
    if encrypted_count:
        warnings.append(f"{encrypted_count} encrypted archive entries present")
    if nested_archives:
        warnings.append(f"Nested archives detected: {nested_archives[:5]}")

    return {
        "format": detected_kind,
        "entry_count": len(entries),
        "total_entry_count": total_entry_count,
        "excessive_entries": excessive_entries,
        "total_uncompressed_bytes": total_uncompressed,
        "total_compressed_bytes": total_compressed,
        "encrypted_entries": encrypted_count,
        "nested_archives": nested_archives,
        "zip_slip_paths": zip_slip_paths,
        "symlink_paths": symlink_paths,
        "zip_bomb_indicator": suspicious_ratio or total_uncompressed > MAX_TOTAL_EXTRACT_BYTES,
        "truncated": truncated_scan or excessive_entries,
        "warnings": warnings,
        "entries": entries,
    }


def _exiftool_normalize_key(key: str) -> str:
    return _EXIFTOOL_KEY_NORM_RE.sub("", key).lower()


def _exiftool_alnum_key(key: str) -> str:
    return _EXIFTOOL_ALNUM_NORM_RE.sub("", key.lower())


def _exiftool_candidate_forms(key: str) -> tuple[str, str, str, str, str]:
    """Compute lowercase, ExifTool-normalized, alnum, and 'Tag'-unprefixed correlation forms."""
    low_k = key.lower()
    norm_k = _exiftool_normalize_key(key)
    alnum_k = _exiftool_alnum_key(key)
    norm_no_tag = re.sub(r"^tag[_-]*", "", norm_k) if norm_k.startswith("tag") else norm_k
    alnum_no_tag = alnum_k[3:] if alnum_k.startswith("tag") else alnum_k
    return low_k, norm_k, alnum_k, norm_no_tag, alnum_no_tag


def _unique_meta_key(target: dict[str, Any], key: str) -> str:
    if key not in target:
        return key
    idx = 2
    while f"{key}#{idx}" in target:
        idx += 1
    return f"{key}#{idx}"


def _sanitize_exiftool_key(
    key_str: str,
    *,
    compiled_custom: re.Pattern[str] | None,
    custom_literal_prefixes: tuple[str, ...],
    suspicious_norm_keys: set[str],
    verified_safe_custom_keys: set[str] | None = None,
    fail_closed_nonstandard_keys: bool = False,
) -> str:
    if "\x00" in key_str:
        return _REDACTED_METADATA_KEY
    if key_str == _REDACTED_METADATA_KEY or key_str.startswith(f"{_REDACTED_METADATA_KEY}#"):
        return key_str

    if len(key_str) > _MAX_METADATA_KEY_CHARS:
        return _REDACTED_METADATA_KEY

    low_k, norm_k, alnum_k, norm_no_tag, alnum_no_tag = _exiftool_candidate_forms(key_str)
    for form in (low_k, norm_k, alnum_k, norm_no_tag, alnum_no_tag):
        if form and form in suspicious_norm_keys:
            return _REDACTED_METADATA_KEY

    direct_red = redact_flags_in_text(key_str, compiled_custom=compiled_custom)
    if direct_red != key_str:
        return direct_red

    # ExifTool strips '{' and '}' (and other punctuation) and prepends 'Tag' to digit/underscore tags.
    for cand_norm in (key_str, norm_k, norm_no_tag):
        if cand_norm and _EXIFTOOL_NORMALIZED_DEFAULT_FLAG_RE.fullmatch(cand_norm):
            return _REDACTED_METADATA_KEY

    if compiled_custom is not None:
        if custom_literal_prefixes:
            for cand_alnum in (alnum_k, alnum_no_tag):
                if cand_alnum:
                    for prefix in custom_literal_prefixes:
                        if cand_alnum.startswith(prefix) and len(cand_alnum) > len(prefix):
                            return _REDACTED_METADATA_KEY
        elif low_k not in _SAFE_STANDARD_EXIFTOOL_KEYS:
            # Custom regex has no recoverable alphanumeric prefix; fail closed on all non-standard keys.
            return _REDACTED_METADATA_KEY

    if low_k in _SAFE_STANDARD_EXIFTOOL_KEYS:
        return key_str

    # Fail closed on non-standard ExifTool keys whenever Pillow could not inspect raw keys
    # or when ExifTool emitted transformed/uncorrelated tags (e.g., XMP or Tag-prefixed keys).
    if fail_closed_nonstandard_keys:
        return _REDACTED_METADATA_KEY
    if verified_safe_custom_keys is not None and low_k not in verified_safe_custom_keys:
        return _REDACTED_METADATA_KEY

    return key_str


def _redact_untrusted_structure(
    obj: Any,
    *,
    compiled_custom: re.Pattern[str] | None = None,
    custom_literal_prefixes: tuple[str, ...] = (),
    suspicious_norm_keys: set[str] | None = None,
    verified_safe_custom_keys: set[str] | None = None,
    fail_closed_nonstandard_keys: bool = False,
    collect_flags_fn: Callable[[str], None] | None = None,
    max_depth: int = _MAX_META_STRUCT_DEPTH,
    max_nodes: int = _MAX_META_STRUCT_NODES,
) -> Any:
    """Recursively redact dict keys (including ExifTool-normalized forms) and values safely."""
    susp_set = suspicious_norm_keys or set()
    limit_nodes = max(1, max_nodes)
    node_count = 0
    deadline = time.monotonic() + 1.0

    def _sanitize_diagnostic_val(dval: Any, depth: int) -> Any:
        nonlocal node_count
        node_count += 1
        if node_count > limit_nodes or depth > max_depth:
            return "[metadata truncated at safety limit]"
        if isinstance(dval, str):
            return sanitize_exiftool_stderr(
                dval,
                compiled_custom=compiled_custom,
                custom_literal_prefixes=custom_literal_prefixes,
            )
        if isinstance(dval, (list, tuple)):
            if dval and depth >= max_depth:
                return "[metadata truncated at safety limit]"
            out_diag: list[Any] = []
            for item in dval:
                if node_count >= limit_nodes:
                    out_diag.append("[metadata truncated at safety limit]")
                    break
                out_diag.append(_sanitize_diagnostic_val(item, depth + 1))
            return out_diag
        if isinstance(dval, dict):
            if dval and depth >= max_depth:
                return "[metadata truncated at safety limit]"
            out_diag_dict: dict[str, Any] = {}
            for dk, dv in dval.items():
                if node_count >= limit_nodes:
                    out_diag_dict[_unique_meta_key(out_diag_dict, "__truncated__")] = (
                        "[metadata truncated at safety limit]"
                    )
                    break
                san_dk = _sanitize_exiftool_key(
                    str(dk),
                    compiled_custom=compiled_custom,
                    custom_literal_prefixes=custom_literal_prefixes,
                    suspicious_norm_keys=susp_set,
                    verified_safe_custom_keys=None,
                    fail_closed_nonstandard_keys=True,
                )
                out_diag_dict[_unique_meta_key(out_diag_dict, san_dk)] = _sanitize_diagnostic_val(
                    dv, depth + 1
                )
            return out_diag_dict
        if dval is None or isinstance(dval, (bool, int, float)):
            return dval
        return EXIFTOOL_STDERR_WITHHELD_NOTICE

    def _walk(val: Any, depth: int) -> Any:
        nonlocal node_count
        node_count += 1
        if node_count > limit_nodes or depth > max_depth:
            return "[metadata truncated at safety limit]"
        if isinstance(val, dict):
            if val and depth >= max_depth:
                return "[metadata truncated at safety limit]"
            out: dict[str, Any] = {}
            for raw_k, raw_v in val.items():
                if node_count >= limit_nodes:
                    out[_unique_meta_key(out, "__truncated__")] = (
                        "[metadata truncated at safety limit]"
                    )
                    break
                sanitized_k = _sanitize_exiftool_key(
                    str(raw_k),
                    compiled_custom=compiled_custom,
                    custom_literal_prefixes=custom_literal_prefixes,
                    suspicious_norm_keys=susp_set,
                    verified_safe_custom_keys=verified_safe_custom_keys,
                    fail_closed_nonstandard_keys=fail_closed_nonstandard_keys,
                )
                is_diag = (
                    str(raw_k).strip().lower() in _EXIFTOOL_DIAGNOSTIC_KEYS
                    or sanitized_k.strip().lower() in _EXIFTOOL_DIAGNOSTIC_KEYS
                )
                if is_diag:
                    out[_unique_meta_key(out, sanitized_k)] = _sanitize_diagnostic_val(
                        raw_v, depth + 1
                    )
                else:
                    out[_unique_meta_key(out, sanitized_k)] = _walk(raw_v, depth + 1)
            return out
        if isinstance(val, (list, tuple)):
            if val and depth >= max_depth:
                return "[metadata truncated at safety limit]"
            out_list: list[Any] = []
            for item in val:
                if node_count >= limit_nodes:
                    out_list.append("[metadata truncated at safety limit]")
                    break
                out_list.append(_walk(item, depth + 1))
            return out_list
        if isinstance(val, str):
            # JSON escapes can restore binary image fields after stdout has
            # already been scanned. Inspect the decoded value before export.
            if "\x00" in val:
                if collect_flags_fn is None:
                    return "[binary metadata value omitted]"
                from engines.forensics.redaction import redact_image_metadata

                safe, _ = redact_image_metadata(
                    val,
                    compiled_custom=compiled_custom,
                    collect_flags_fn=collect_flags_fn,
                    max_output_chars=_MAX_METADATA_RAW_CHARS,
                    deadline=deadline,
                )
                return safe
            return redact_flags_in_text(val, compiled_custom=compiled_custom)
        return val

    return _walk(obj, 0)


_NON_LF_LINE_SEPS = ("\r", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029")


def _split_strict_lf_lines(text: str) -> list[str]:
    """Split text strictly on LF ('\\n') so CR/VT/FF/Unicode line separators cannot fragment ExifTool lines."""
    if not text:
        return []
    parts = text.split("\n")
    lines = [p + "\n" for p in parts[:-1]]
    if parts[-1]:
        lines.append(parts[-1])
    return lines


def sanitize_exiftool_text_line(
    line: str,
    *,
    compiled_custom: re.Pattern[str] | None = None,
    custom_literal_prefixes: tuple[str, ...] = (),
) -> str:
    """Sanitize one ExifTool table line fail-closed (keeping safe standard keys, withholding unrecognized lines)."""
    has_nl = line.endswith("\n")
    body = line[:-1] if has_nl else line
    has_cr = body.endswith("\r")
    if has_cr:
        body = body[:-1]
    eol = "\r\n" if has_cr and has_nl else ("\n" if has_nl else ("\r" if has_cr else ""))

    stripped = body.strip()
    if not stripped or stripped in _EXIFTOOL_ALREADY_WITHHELD_NOTICES:
        return line
    if _EXIFTOOL_BENIGN_SUMMARY_RE.fullmatch(body):
        return line
    if "\x00" in body or any(sep in body for sep in _NON_LF_LINE_SEPS):
        return EXIFTOOL_LINE_WITHHELD_NOTICE + eol

    from engines.forensics.redaction import redact_forensics_text

    # Scrub complete (and unterminated trailing) flag tokens first so colons inside flag literals cannot split keys.
    body_red = (
        redact_forensics_text(body, compiled_custom=compiled_custom, trailing_truncated=True)
        if not has_nl
        else redact_flags_in_text(body, compiled_custom=compiled_custom)
    )
    match = _EXIFTOOL_TABLE_LINE_RE.match(body_red)
    if match is None:
        return EXIFTOOL_LINE_WITHHELD_NOTICE + eol

    group_tok, raw_key, raw_val = match.group(1), match.group(3).strip(), match.group(4)
    group_name = group_tok[1:-1]
    if (
        group_name not in _SAFE_EXIFTOOL_FAMILY0_GROUPS
        or redact_flags_in_text(group_tok, compiled_custom=compiled_custom) != group_tok
    ):
        return EXIFTOOL_LINE_WITHHELD_NOTICE + eol

    safe_key = _sanitize_exiftool_key(
        raw_key,
        compiled_custom=compiled_custom,
        custom_literal_prefixes=custom_literal_prefixes,
        suspicious_norm_keys=set(),
        verified_safe_custom_keys=None,
        fail_closed_nonstandard_keys=True,
    )
    if safe_key.strip().lower() in _EXIFTOOL_DIAGNOSTIC_KEYS:
        safe_val = sanitize_exiftool_stderr(
            raw_val,
            compiled_custom=compiled_custom,
            custom_literal_prefixes=custom_literal_prefixes,
        )
    else:
        safe_val = redact_forensics_text(
            raw_val,
            compiled_custom=compiled_custom,
            trailing_truncated=not has_nl,
        )
    return f"{group_tok:<15} {safe_key:<31} : {safe_val}{eol}"


def sanitize_exiftool_stdout(
    text: str,
    *,
    json_output: bool,
    was_truncated: bool = False,
    compiled_custom: re.Pattern[str] | None = None,
    custom_literal_prefixes: tuple[str, ...] = (),
) -> str:
    """Sanitize standalone ExifTool stdout fail-closed across JSON and table text modes."""
    if not text:
        return ""
    if json_output:
        if was_truncated or any(
            line.strip() in _EXIFTOOL_ALREADY_WITHHELD_NOTICES for line in text.split("\n")
        ):
            return EXIFTOOL_JSON_WITHHELD_NOTICE
        try:
            parsed = json.loads(text)
        except Exception:
            return EXIFTOOL_JSON_WITHHELD_NOTICE
        if not isinstance(parsed, (dict, list)):
            return EXIFTOOL_JSON_WITHHELD_NOTICE
        sanitized = _redact_untrusted_structure(
            parsed,
            compiled_custom=compiled_custom,
            custom_literal_prefixes=custom_literal_prefixes,
            suspicious_norm_keys=set(),
            verified_safe_custom_keys=None,
            fail_closed_nonstandard_keys=True,
        )
        return json.dumps(sanitized, indent=2) + "\n"

    return "".join(
        sanitize_exiftool_text_line(
            line,
            compiled_custom=compiled_custom,
            custom_literal_prefixes=custom_literal_prefixes,
        )
        for line in _split_strict_lf_lines(text)
    )


def _is_allowlisted_exiftool_diagnostic(line_body: str) -> bool:
    """Allow only known static, non-interpolating ExifTool Warning/Error diagnostic messages."""
    candidate = line_body.strip()
    if not candidate or len(candidate) > _MAX_EXIFTOOL_DIAGNOSTIC_LINE_CHARS:
        return False
    for prefix in ("Warning: ", "Error: "):
        if candidate.startswith(prefix):
            candidate = candidate[len(prefix) :].strip()
            break
    if candidate.endswith(" - ./target_artifact"):
        candidate = candidate[: -len(" - ./target_artifact")].strip()
    return candidate in _SAFE_EXIFTOOL_DIAGNOSTICS


def sanitize_exiftool_stderr(
    text: str,
    *,
    compiled_custom: re.Pattern[str] | None = None,
    custom_literal_prefixes: tuple[str, ...] = (),
) -> str:
    """Allowlist static benign ExifTool diagnostics and fail closed on unrecognized/interpolated lines."""
    if not text:
        return ""
    if len(text) > _MAX_METADATA_RAW_CHARS:
        return EXIFTOOL_STDERR_WITHHELD_NOTICE + ("\n" if text.endswith("\n") else "")

    out_lines: list[str] = []
    for idx, line in enumerate(_split_strict_lf_lines(text)):
        if idx >= _MAX_EXIFTOOL_DIAGNOSTIC_LINES:
            out_lines.append(
                EXIFTOOL_STDERR_WITHHELD_NOTICE + ("\n" if text.endswith("\n") else "")
            )
            break
        has_nl = line.endswith("\n")
        body = line[:-1] if has_nl else line
        has_cr = body.endswith("\r")
        if has_cr:
            body = body[:-1]
        eol = "\r\n" if has_cr and has_nl else ("\n" if has_nl else ("\r" if has_cr else ""))

        stripped = body.strip()
        if not stripped or stripped in _EXIFTOOL_ALREADY_WITHHELD_NOTICES:
            out_lines.append(line)
            continue

        if len(body) <= _MAX_EXIFTOOL_DIAGNOSTIC_LINE_CHARS and _is_allowlisted_exiftool_diagnostic(
            body
        ):
            red = redact_flags_in_text(body, compiled_custom=compiled_custom)
            if red == body:
                out_lines.append(body + eol)
                continue

        out_lines.append(EXIFTOOL_STDERR_WITHHELD_NOTICE + eol)
    return "".join(out_lines)


def _pillow_image_header(img: Image.Image) -> dict[str, Any]:
    """Snapshot header fields before the caller closes its freshly opened image."""
    header: dict[str, Any] = {
        "format": img.format,
        "mode": img.mode,
        "width": img.width,
        "height": img.height,
    }
    if img.format != "GIF":
        header["frames"] = getattr(img, "n_frames", 1)
        return header

    # GIF n_frames walks the whole file. Use Pillow's own header-only step
    # with a cap and one lookahead, without decoding the pixels via seek().
    count = 1
    deadline = time.monotonic() + 0.25
    while isinstance(img, GifImagePlugin.GifImageFile) and count <= 32 and time.monotonic() < deadline:
        try:
            img._seek(count, update_image=False)
        except EOFError:
            header["frames"] = count
            return header
        count += 1
    header["frames"] = count
    header["frames_is_lower_bound"] = True
    return header


def _sanitize_pillow_info_dict(
    raw_info: Any,
    *,
    resolved_custom: re.Pattern[str] | None,
    custom_literal_prefixes: tuple[str, ...],
    collect_flags_fn: Callable[[str], None],
    suspicious_norm_keys: set[str],
    verified_safe_custom_keys: set[str],
) -> tuple[dict[str, str], bool, int, bool]:
    """Bound and sanitize Pillow ``img.info`` by entry count, key/value types, and aggregate size."""
    from engines.forensics.redaction import redact_image_metadata

    if not isinstance(raw_info, dict):
        return {}, False, 0, False

    safe_info: dict[str, str] = {}
    entries_emitted = 0
    aggregate_chars = 0
    info_truncated = False
    saw_oversized_key = False

    deadline = time.monotonic() + 1.0

    def _metadata_value(value: str | bytes, limit: int) -> str:
        safe, _ = redact_image_metadata(
            value,
            compiled_custom=resolved_custom,
            collect_flags_fn=collect_flags_fn,
            max_output_chars=MAX_PILLOW_METADATA_VALUE_CHARS,
            max_input_units=limit,
            deadline=deadline,
        )
        return safe

    def _coerce_bounded_key(k: Any) -> tuple[str, bool] | None:
        nonlocal saw_oversized_key
        if isinstance(k, (str, bytes)):
            bounded = k[:_MAX_METADATA_RAW_CHARS]
            has_nul = b"\0" in bounded if isinstance(bounded, bytes) else "\0" in bounded
            if has_nul:
                # Collect encoded candidates before marking the whole key unsafe.
                # Preserve its original spelling only for private ExifTool correlation.
                _metadata_value(k, _MAX_METADATA_RAW_CHARS)
            key = bounded.decode("utf-8", errors="replace") if isinstance(bounded, bytes) else bounded
            return key, has_nul or len(k) > _MAX_METADATA_KEY_CHARS
        if isinstance(k, bool):
            return ("true" if k else "false"), False
        if isinstance(k, int):
            if k.bit_length() > _MAX_PILLOW_NUMERIC_BITS:
                return "", True
            return str(k), False
        if isinstance(k, float):
            return str(k)[:64], False
        # Never invoke str()/repr() on arbitrary non-primitive key objects.
        saw_oversized_key = True
        return None

    def _coerce_bounded_nested(node: Any, depth: int, state: list[int]) -> Any:
        state[0] += 1
        if state[0] > _MAX_PILLOW_NESTED_NODES or depth > _MAX_PILLOW_NESTED_DEPTH:
            return "[truncated]"
        if node is None or isinstance(node, bool):
            return node
        if isinstance(node, int):
            if node.bit_length() > _MAX_PILLOW_NUMERIC_BITS:
                return "[numeric omitted]"
            return node
        if isinstance(node, float):
            return node if math.isfinite(node) else str(node)[:16]
        if isinstance(node, (str, bytes)):
            return _metadata_value(node, _MAX_PILLOW_NESTED_STR_CHARS)
        if isinstance(node, list):
            if node and depth >= _MAX_PILLOW_NESTED_DEPTH:
                return ["[truncated]"]
            out_l: list[Any] = []
            for item in node:
                if state[0] >= _MAX_PILLOW_NESTED_NODES:
                    out_l.append("[truncated]")
                    break
                out_l.append(_coerce_bounded_nested(item, depth + 1, state))
            return out_l
        if isinstance(node, dict):
            if node and depth >= _MAX_PILLOW_NESTED_DEPTH:
                return {"__truncated__": "[truncated]"}
            out_d: dict[str, Any] = {}
            for nk, nv in node.items():
                if state[0] >= _MAX_PILLOW_NESTED_NODES:
                    out_d[_unique_meta_key(out_d, "__truncated__")] = "[truncated]"
                    break
                coerced_nk = _coerce_bounded_key(nk)
                if coerced_nk is None:
                    san_nk = _REDACTED_METADATA_KEY
                else:
                    nk_str, nk_over = coerced_nk
                    if nk_over:
                        collect_flags_fn(nk_str)
                        san_nk = _REDACTED_METADATA_KEY
                    else:
                        collect_flags_fn(nk_str)
                        red_nk_full = redact_flags_in_text(nk_str, compiled_custom=resolved_custom)
                        if red_nk_full != nk_str:
                            san_nk = _REDACTED_METADATA_KEY
                        else:
                            san_nk = _sanitize_exiftool_key(
                                nk_str,
                                compiled_custom=resolved_custom,
                                custom_literal_prefixes=custom_literal_prefixes,
                                suspicious_norm_keys=suspicious_norm_keys,
                                verified_safe_custom_keys=None,
                                fail_closed_nonstandard_keys=True,
                            )
                out_d[_unique_meta_key(out_d, san_nk)] = _coerce_bounded_nested(
                    nv, depth + 1, state
                )
            return out_d
        # Never call str() or repr() on arbitrary objects.
        return "[unsupported metadata object omitted]"

    for index, (k, v) in enumerate(raw_info.items()):
        if index >= MAX_PILLOW_METADATA_ENTRIES or time.monotonic() >= deadline:
            info_truncated = True
            break
        if not isinstance(v, (str, bytes, int, float, dict, list)):
            continue
        coerced_k = _coerce_bounded_key(k)
        if coerced_k is None:
            continue
        raw_k, key_is_oversized = coerced_k

        if key_is_oversized or len(raw_k) > _MAX_METADATA_KEY_CHARS:
            saw_oversized_key = True
            bounded_raw_k = raw_k[:_MAX_METADATA_RAW_CHARS]
            collect_flags_fn(bounded_raw_k)
            for sample_k in (bounded_raw_k, raw_k[:_MAX_METADATA_KEY_CHARS]):
                for form in _exiftool_candidate_forms(sample_k):
                    if form:
                        suspicious_norm_keys.add(form)
            red_k = _REDACTED_METADATA_KEY
        else:
            collect_flags_fn(raw_k)
            red_k_full = redact_flags_in_text(raw_k, compiled_custom=resolved_custom)
            low_k, norm_k, alnum_k, norm_no_tag, alnum_no_tag = _exiftool_candidate_forms(raw_k)
            starts_ascii_alpha = bool(raw_k) and raw_k[0].isascii() and raw_k[0].isalpha()
            matches_custom_prefix = bool(
                resolved_custom is not None
                and custom_literal_prefixes
                and any(
                    cand_a.startswith(p) and len(cand_a) > len(p)
                    for cand_a in (alnum_k, alnum_no_tag)
                    if cand_a
                    for p in custom_literal_prefixes
                )
            )
            matches_default_norm = bool(
                _EXIFTOOL_NORMALIZED_DEFAULT_FLAG_RE.fullmatch(norm_k)
                or _EXIFTOOL_NORMALIZED_DEFAULT_FLAG_RE.fullmatch(norm_no_tag)
            )
            if (
                red_k_full != raw_k
                or matches_custom_prefix
                or matches_default_norm
                or (
                    low_k not in _SAFE_STANDARD_EXIFTOOL_KEYS
                    and (not starts_ascii_alpha or norm_k != low_k or alnum_k != low_k)
                )
            ):
                for form in (low_k, norm_k, alnum_k, norm_no_tag, alnum_no_tag):
                    if form:
                        suspicious_norm_keys.add(form)
                red_k = _REDACTED_METADATA_KEY
            else:
                verified_safe_custom_keys.add(low_k)
                red_k = red_k_full[:128]

        if isinstance(v, bool):
            red_v = "true" if v else "false"
        elif isinstance(v, int):
            if v.bit_length() > _MAX_PILLOW_NUMERIC_BITS:
                red_v = "[metadata value omitted: exceeded numeric safety limit]"
            else:
                red_v = str(v)[:MAX_PILLOW_METADATA_VALUE_CHARS]
        elif isinstance(v, float):
            red_v = str(v)[:64]
        elif isinstance(v, (str, bytes)):
            red_v = _metadata_value(v, _MAX_METADATA_RAW_CHARS)
        else:
            san_struct = _coerce_bounded_nested(v, 0, [0])
            dumped = json.dumps(san_struct, separators=(",", ":"), ensure_ascii=False)
            if len(dumped) > MAX_PILLOW_METADATA_VALUE_CHARS:
                red_v = dumped[: MAX_PILLOW_METADATA_VALUE_CHARS - 14] + "...[truncated]"
            else:
                red_v = dumped

        unique_k = _unique_meta_key(safe_info, red_k)
        projected_chars = aggregate_chars + len(unique_k) + len(red_v)
        if projected_chars > MAX_PILLOW_METADATA_AGGREGATE_CHARS:
            info_truncated = True
            break

        safe_info[unique_k] = red_v
        entries_emitted += 1
        aggregate_chars = projected_chars

    omitted_entries = max(1, len(raw_info) - entries_emitted) if info_truncated else 0
    return safe_info, info_truncated, omitted_entries, saw_oversized_key


def extract_metadata(
    blob_path: Path,
    detected_kind: str,
    workdir_base: Path | None,
    run_external_tools: bool,
    *,
    flag_regex: str | None = None,
    compiled_flag_regex: re.Pattern[str] | None = None,
) -> dict[str, Any]:
    """Extract Pillow image metadata and optional ExifTool/Binwalk summaries via runner.executor."""
    resolved_custom = (
        compiled_flag_regex
        if compiled_flag_regex is not None
        else (compile_safe_flag_regex(flag_regex) if flag_regex and flag_regex.strip() else None)
    )
    custom_literal_prefixes = extract_custom_literal_prefixes(flag_regex)
    metadata_flag_candidates: list[str] = []
    suspicious_norm_keys: set[str] = set()
    verified_safe_custom_keys: set[str] = set()
    saw_oversized_pillow_key = False
    pillow_info_truncated = False

    def _collect_flags(raw_text: str) -> None:
        if not raw_text or len(metadata_flag_candidates) >= 50:
            return
        for cand in extract_flag_candidates(raw_text, compiled_custom=resolved_custom):
            if cand not in metadata_flag_candidates:
                metadata_flag_candidates.append(cand)
                if len(metadata_flag_candidates) >= 50:
                    break

    pillow_info: dict[str, Any] | None = None
    pillow_warning: str | None = None
    if detected_kind in ("png", "jpeg", "gif", "bmp"):
        try:
            with Image.open(blob_path) as img:
                (
                    safe_info,
                    pillow_info_truncated,
                    omitted_info_entries,
                    saw_oversized_pillow_key,
                ) = _sanitize_pillow_info_dict(
                    img.info or {},
                    resolved_custom=resolved_custom,
                    custom_literal_prefixes=custom_literal_prefixes,
                    collect_flags_fn=_collect_flags,
                    suspicious_norm_keys=suspicious_norm_keys,
                    verified_safe_custom_keys=verified_safe_custom_keys,
                )
                pillow_info = {
                    **_pillow_image_header(img),
                    "info": safe_info,
                    "info_truncated": pillow_info_truncated,
                    "info_omitted_count": omitted_info_entries,
                }
                if pillow_info_truncated:
                    pillow_warning = (
                        f"Pillow image metadata truncated at safety limit "
                        f"({len(safe_info)} entries retained, {omitted_info_entries} omitted)"
                    )
                if pillow_info.get("frames_is_lower_bound"):
                    pillow_warning = ((pillow_warning or "") + " GIF frame count is a lower bound.").strip()
        except (Image.DecompressionBombError, Image.DecompressionBombWarning):
            pillow_info = None
            pillow_warning = "Image dimensions exceed safe pixel limit (potential decompression bomb)"
        except Exception:
            pillow_info = None

    exiftool_data: dict[str, Any] | list[Any] | None = None
    binwalk_output = ""
    if run_external_tools and workdir_base is not None:
        try:
            exif_res = run_tool_job(
                tool_id="exiftool",
                params={"json_output": True},
                blob_path=blob_path,
                workdir_base=workdir_base,
            )
            if exif_res.status == "succeeded" and exif_res.stdout.strip():
                _collect_flags(exif_res.stdout)
                parsed_exif = json.loads(exif_res.stdout)
                _collect_flags(json.dumps(parsed_exif))
                exiftool_data = _redact_untrusted_structure(
                    parsed_exif,
                    compiled_custom=resolved_custom,
                    collect_flags_fn=_collect_flags,
                    custom_literal_prefixes=custom_literal_prefixes,
                    suspicious_norm_keys=suspicious_norm_keys,
                    verified_safe_custom_keys=verified_safe_custom_keys if pillow_info is not None else None,
                    fail_closed_nonstandard_keys=(
                        pillow_info is None or saw_oversized_pillow_key or pillow_info_truncated
                    ),
                )
        except Exception:
            exiftool_data = None

        try:
            bw_res = run_tool_job(
                tool_id="binwalk",
                params={},
                blob_path=blob_path,
                workdir_base=workdir_base,
            )
            if bw_res.status == "succeeded" and bw_res.stdout:
                _collect_flags(bw_res.stdout)
                if "\x00" in bw_res.stdout:
                    from engines.forensics.redaction import redact_image_metadata

                    binwalk_output, _ = redact_image_metadata(
                        bw_res.stdout,
                        compiled_custom=resolved_custom,
                        collect_flags_fn=_collect_flags,
                        max_output_chars=8000,
                    )
                else:
                    binwalk_output = redact_flags_in_text(
                        bw_res.stdout, compiled_custom=resolved_custom
                    ).strip()[:8000]
        except Exception:
            binwalk_output = ""

    return {
        "pillow": pillow_info,
        "pillow_warning": pillow_warning,
        "exiftool": exiftool_data,
        "binwalk_summary": binwalk_output,
        "_flag_candidates": metadata_flag_candidates,
    }


def build_notable_and_suggestions(
    *,
    type_info: dict[str, Any],
    entropy_info: dict[str, Any],
    strings_info: dict[str, Any],
    embedded_info: dict[str, Any],
    archive_info: dict[str, Any] | None,
    metadata_info: dict[str, Any],
) -> tuple[list[dict[str, str]], list[dict[str, Any]]]:
    """Produce explainable notable artifact alerts and ranked category suggestions."""
    notables: list[dict[str, str]] = []
    scores: dict[str, int] = {}
    reasons: dict[str, list[str]] = {}
    steps: dict[str, list[str]] = {}

    def _bump(cat: str, pts: int, reason: str, step: str) -> None:
        scores[cat] = scores.get(cat, 0) + pts
        reasons.setdefault(cat, []).append(reason)
        if step not in steps.setdefault(cat, []):
            steps[cat].append(step)

    kind = type_info["detected_kind"]
    if type_info["extension_mismatch"]:
        notables.append({"id": "type_mismatch", "severity": "warning", "message": type_info["mismatch_reason"]})
        _bump("forensics", 40, type_info["mismatch_reason"], "Run 'file' and inspect file magic bytes in Hex Viewer.")

    if entropy_info["high_entropy"]:
        notables.append({"id": "high_entropy", "severity": "notable", "message": f"High overall entropy ({entropy_info['overall']} bits/byte)"})
        _bump("crypto", 30, f"High entropy ({entropy_info['overall']}) suggests encryption or compression.", "Inspect entropy profile and check for XOR/ciphered payloads.")

    if embedded_info["trailing_data"]:
        td = embedded_info["trailing_data"]
        notables.append({"id": "trailing_data", "severity": "warning", "message": f"{td['trailing_bytes']} trailing bytes after {td['format'].upper()} EOF"})
        _bump("forensics", 45, f"Trailing data ({td['trailing_bytes']} bytes) appended past image EOF.", "Inspect trailing offset with Hex Viewer or Binwalk.")

    if embedded_info["embedded_signatures"]:
        notables.append({"id": "embedded_signatures", "severity": "notable", "message": f"{len(embedded_info['embedded_signatures'])} embedded file signature(s) found at non-zero offsets"})
        _bump("forensics", 35, "Embedded headers detected inside payload.", "Run Binwalk scan to inspect embedded offsets.")

    if kind in ("png", "bmp", "wav"):
        notables.append({"id": "lsb_relevant", "severity": "info", "message": f"Lossless format ({kind.upper()}) suitable for LSB steganography"})
        _bump("stego", 35, f"Lossless {kind.upper()} file format.", "Check color/bit planes, metadata comments, and trailing chunks.")

    if kind in ("elf", "pe", "macho"):
        notables.append({"id": "executable_binary", "severity": "notable", "message": f"Executable binary detected ({kind.upper()})"})
        _bump("reversing", 50, f"Compiled {kind.upper()} executable.", "Run strings and inspect sections/symbols (do not execute untrusted binaries directly).")
        _bump("pwn", 25, f"Compiled {kind.upper()} binary.", "Check binary security mitigations and strings.")

    if kind in ("pcap", "pcapng"):
        notables.append({"id": "packet_capture", "severity": "notable", "message": f"Network packet capture ({kind.upper()})"})
        _bump("network", 55, "Packet capture contains network streams.", "Inspect protocol hierarchy, HTTP/DNS streams, and credentials.")
        _bump("forensics", 30, "Network capture artifact.", "Extract strings and inspect transferred objects.")

    if archive_info:
        for warn in archive_info.get("warnings", []):
            notables.append({"id": "archive_warning", "severity": "warning", "message": warn})
        _bump("forensics", 30, f"Archive with {archive_info.get('entry_count', 0)} entries.", "Review archive entry safety report before any controlled extraction.")

    iocs = strings_info["iocs"]
    if iocs["flag_candidates"]:
        notables.append({"id": "flag_candidates", "severity": "warning", "message": f"{len(iocs['flag_candidates'])} flag candidate string(s) detected in artifact"})
    if iocs["jwts"] or iocs["urls"]:
        _bump("web", 25, "Extracted URLs or JWT tokens from artifact.", "Inspect JWT claims/signatures or HTTP endpoints.")
    if iocs["pem_headers"]:
        notables.append({"id": "pem_key_material", "severity": "notable", "message": "PEM key/certificate header detected"})
        _bump("crypto", 40, "PEM header found in strings.", "Extract PEM block and inspect RSA/key parameters.")

    pillow_info = metadata_info.get("pillow")
    if pillow_info and pillow_info.get("info"):
        notables.append({"id": "image_metadata_chunks", "severity": "info", "message": f"Image contains metadata keys: {', '.join(list(pillow_info['info'].keys())[:5])}"})
    if metadata_info.get("pillow_warning"):
        notables.append(
            {
                "id": "image_decompression_bomb",
                "severity": "warning",
                "message": str(metadata_info["pillow_warning"]),
            }
        )
        _bump("forensics", 35, str(metadata_info["pillow_warning"]), "Inspect raw image headers safely in Hex Viewer.")

    if not scores:
        _bump("misc", 20, "General binary/text artifact.", "Inspect extracted strings and hex dump.")

    ranked = sorted(scores.items(), key=lambda kv: kv[1], reverse=True)
    suggestions = [
        {
            "category": cat,
            "score": pts,
            "reasons": reasons.get(cat, []),
            "next_steps": steps.get(cat, []),
        }
        for cat, pts in ranked
    ]
    return notables, suggestions


def analyze_file_blob(
    blob_path: Path,
    original_filename: str,
    *,
    flag_regex: str | None = None,
    workdir_base: Path | None = None,
    run_external_tools: bool = True,
) -> dict[str, Any]:
    """Run full deterministic analysis on a stored blob without mutating it or loading whole large files."""
    hashes, entropy_info = _stream_hashes_and_entropy(blob_path)
    total_size = int(hashes["size_bytes"])
    with open(blob_path, "rb") as fh:
        head_sample = fh.read(4_000_000)

    compiled_custom = (
        compile_safe_flag_regex(flag_regex) if flag_regex and flag_regex.strip() else None
    )
    type_info = detect_file_type_and_mismatch(head_sample, original_filename)
    strings_info = extract_strings_and_iocs(
        head_sample,
        flag_regex=flag_regex,
        compiled_flag_regex=compiled_custom,
        total_size=total_size,
    )
    embedded_info = detect_embedded_and_trailing(
        blob_path, head_sample=head_sample, total_size=total_size
    )
    archive_info = inspect_archive_safety(blob_path, type_info["detected_kind"])
    metadata_info = extract_metadata(
        blob_path,
        type_info["detected_kind"],
        workdir_base,
        run_external_tools,
        flag_regex=flag_regex,
        compiled_flag_regex=compiled_custom,
    )

    # Merge flag candidates extracted before redaction from Pillow/ExifTool/Binwalk metadata
    for fl in metadata_info.pop("_flag_candidates", []):
        if fl not in strings_info["iocs"]["flag_candidates"]:
            strings_info["iocs"]["flag_candidates"].append(fl)

    notables, suggestions = build_notable_and_suggestions(
        type_info=type_info,
        entropy_info=entropy_info,
        strings_info=strings_info,
        embedded_info=embedded_info,
        archive_info=archive_info,
        metadata_info=metadata_info,
    )

    return {
        "hashes": hashes,
        "type_info": type_info,
        "entropy": entropy_info,
        "strings": strings_info,
        "embedded": embedded_info,
        "archive": archive_info,
        "metadata": metadata_info,
        "notables": notables,
        "suggestions": suggestions,
    }
