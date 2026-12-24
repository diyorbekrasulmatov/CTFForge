"""Clean-room image steganography, PNG chunk/CRC & IHDR repair, bit-plane, LSB, palette, and GIF inspector."""

from __future__ import annotations

import base64
import io
import re
import struct
import time
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np
from PIL import Image

from app.core.crypto import _CANONICAL_DEFAULT_FLAG_PREFIXES
from engines.file_analyzer.analyzer import _REDACTED_METADATA_KEY
from engines.forensics.redaction import (
    _build_custom_profile,
    _byte_in_unbounded_run,
    _extend_unbounded_run_right,
    format_hex_lines,
    redact_flags_in_bytes,
    redact_image_metadata,
)
from engines.flags import compile_safe_flag_regex, extract_flag_candidates, redact_flags_in_text

Image.MAX_IMAGE_PIXELS = 16_000_000

MAX_IMAGE_DIMENSION = 4096
MAX_IMAGE_PIXELS = 16_000_000
MAX_PNG_CHUNKS = 512
MAX_ZTXT_INFLATE_BYTES = 65_536
MAX_IDAT_INFLATE_BYTES = 67_108_864  # 64 MiB
MAX_IHDR_CRC_ITERATIONS = 500_000
_MAX_PREVIEW_LSB_SCAN_BYTES = 131_072


# All built-in flag patterns end their prefix in two ASCII characters with no
# non-ASCII case variants. Filter out random packed pixels before decoding them.
_DEFAULT_SUFFIXES = frozenset(
    (prefix[-2:] + "{").encode("ascii") for prefix in _CANONICAL_DEFAULT_FLAG_PREFIXES
)


@dataclass
class _PreviewGuard:
    """Check source samples and the exact pixels about to be published under one deadline."""

    deadline: float
    compiled_custom: re.Pattern[str] | None
    candidates: list[str]
    ones_ratio: float = 0.0

    def expired(self) -> bool:
        return time.monotonic() >= self.deadline

    def scan(self, data: bytes) -> int:
        if self.expired():
            return 1
        if self.compiled_custom is None:
            if b"{" not in data:
                return 0
            # Removing NULs here also covers both UTF-16 byte orders. Always
            # send the untouched bytes to the actual redactor.
            lower = data.lower().replace(b"\0", b"")
            if not any(needle in lower for needle in _DEFAULT_SUFFIXES):
                return 0
        result = redact_flags_in_bytes(
            data, compiled_custom=self.compiled_custom, deadline=self.deadline
        )
        for item in result.flag_candidates:
            if len(self.candidates) >= 50:
                break
            if item not in self.candidates:
                self.candidates.append(item)
        return result.redacted_spans_count or int(self.expired())

    def pixels(self, rgba: np.ndarray, planes: range, *, source_only: bool = False) -> int:
        # Never materialize a full-resolution array per traversal. The source
        # sampling cap covers every emitted preview (512 * 512 * 4 bits).
        max_bits = _MAX_PREVIEW_LSB_SCAN_BYTES * 8
        for ordered in (rgba, rgba.swapaxes(0, 1)):
            if self.expired():
                return 1
            width = ordered.shape[1]
            bounded = ordered[: (max_bits + width - 1) // width]
            for channel in ("R", "G", "B", "A", "gray", "RGB", "RGBA", "BGR", "BGRA"):
                if self.expired():
                    return 1
                if channel == "gray":
                    samples = _gray(bounded)
                elif len(channel) == 1:
                    samples = bounded[:, :, "RGBA".index(channel)]
                else:
                    samples = bounded[:, :, ["RGBA".index(c) for c in channel]]
                flat = samples.reshape(-1)[:max_bits]
                if not source_only:
                    found = self.scan(flat.tobytes())
                    if found:
                        return found
                for plane in planes:
                    bits = (flat >> plane) & 1
                    for order in ("big", "little"):
                        found = self.scan(np.packbits(bits, bitorder=order).tobytes())
                        if found:
                            return found
        return int(self.expired())

    def preview(
        self,
        image: Image.Image,
        *,
        max_dim: int,
        channel: str | None = None,
        bit_plane: int = 0,
    ) -> tuple[Image.Image, int]:
        """Suppress an unsafe frame wholesale. Bit clearing alone can preserve gray-mean data."""
        palette = getattr(image, "_frame_palette", None)
        palette_bytes = getattr(palette, "palette", None)
        if not palette_bytes and image.mode == "P":
            palette_bytes = image.getpalette()
        found = self.scan(bytes(palette_bytes[:768])) if palette_bytes else 0
        rgba = image.convert("RGBA")
        scaled = _downscale_nearest_if_needed(rgba, max_dim=max_dim)
        planes = range(8) if channel is None else range(bit_plane, bit_plane + 1)
        if not found:
            found = self.pixels(np.asarray(scaled), planes)
        if not found and rgba.size != scaled.size:
            found = self.pixels(np.asarray(rgba), planes, source_only=True)
        if channel is not None:
            if channel not in ("R", "G", "B", "A", "gray"):
                raise ValueError("Unsupported image channel")
            if not found:
                arr = np.asarray(rgba)
                values = _gray(arr) if channel == "gray" else arr[:, :, "RGBA".index(channel)]
                plane = (values >> bit_plane) & 1
                self.ones_ratio = float(np.mean(plane))
                scaled = _downscale_nearest_if_needed(Image.fromarray(plane * 255), max_dim=max_dim)
                # Converting a binary grayscale PNG to RGB repeats bits and
                # inserts opaque alpha. Check the resulting channel layouts too.
                found = self.pixels(np.asarray(scaled.convert("RGBA")), range(1))
        if found or self.expired():
            self.ones_ratio = 0.0
            return Image.new("L" if channel else "RGBA", scaled.size, 0), max(1, found)
        scaled.info.clear()
        return scaled, 0


def _gray(arr: np.ndarray) -> np.ndarray:
    return (arr[:, :, :3].sum(axis=2, dtype=np.uint16) // 3).astype(np.uint8)


def _downscale_nearest_if_needed(img: Image.Image, *, max_dim: int) -> Image.Image:
    w, h = img.size
    if w > max_dim or h > max_dim:
        scale = min(max_dim / max(1, w), max_dim / max(1, h))
        new_w = max(1, int(round(w * scale)))
        new_h = max(1, int(round(h * scale)))
        return img.resize((new_w, new_h), resample=Image.Resampling.NEAREST)
    return img


MAX_BITPLANE_PREVIEW_DIM = 512
MAX_GIF_FRAMES = 32
MAX_GIF_THUMB_DIM = 256
MAX_LSB_EXTRACT_BYTES = 16_384

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"

VISUAL_REDACTION_LIMITATION = (
    "Digital LSB, palette, and metadata flag tokens are vaulted and scrubbed before rendering; "
    "however, pixel-drawn graphical glyphs in image planes cannot be deterministically regex-redacted "
    "offline without OCR, so rendered PNG previews are strictly ephemeral (Cache-Control: no-store) "
    "and never persisted to storage, artifacts, logs, or reports."
)

_SAFE_PNG_TEXT_KEYWORDS = frozenset(
    {
        "title",
        "author",
        "description",
        "copyright",
        "creation time",
        "software",
        "disclaimer",
        "warning",
        "source",
        "comment",
        "xml:com.adobe.xmp",
    }
)


def _encode_clean_ephemeral_png(img: Image.Image, *, max_dim: int) -> tuple[str, int, int]:
    """Downscale with NEAREST if needed and encode a metadata-free PNG data URL in memory."""
    w, h = img.size
    if w > max_dim or h > max_dim:
        scale = min(max_dim / max(1, w), max_dim / max(1, h))
        new_w = max(1, int(round(w * scale)))
        new_h = max(1, int(round(h * scale)))
        img = img.resize((new_w, new_h), resample=Image.Resampling.NEAREST)
    out = io.BytesIO()
    # Explicitly pass no pnginfo/exif so zero source metadata chunks survive into preview bytes
    img.save(out, format="PNG", optimize=False)
    b64 = base64.b64encode(out.getvalue()).decode("ascii")
    return f"data:image/png;base64,{b64}", img.size[0], img.size[1]


def _bounded_zlib_inflate(comp_data: bytes, max_bytes: int) -> tuple[bytes, bool]:
    """Inflate zlib stream strictly up to max_bytes without unbounded allocation."""
    decomp = zlib.decompressobj()
    out = decomp.decompress(comp_data, max_bytes)
    # flush(length) only sets an initial buffer size. A missing end marker
    # means the sample is incomplete even when no more output is buffered.
    truncated = not decomp.eof or bool(decomp.unconsumed_tail or decomp.unused_data)
    return out, truncated


# Only pixel-essential PNG chunks are retained for Pillow decoding; all ancillary metadata chunks
# (including compressed iCCP, zTXt, iTXt, tEXt, eXIf, sPLT, and private chunks) are stripped.
_ALLOWED_PNG_PIXEL_CHUNKS = frozenset({b"IHDR", b"PLTE", b"tRNS", b"IDAT", b"IEND"})
_MAX_PNG_SANITIZE_BYTES = 52_428_800


def _build_stripped_png_stream(blob_path: Path) -> io.BytesIO | None:
    """Stream-sanitize a PNG into a single in-memory ``BytesIO`` containing only pixel-essential chunks.

    Returns ``None`` strictly when ``blob_path`` does not begin with a PNG signature.
    Fail-closed: any file starting with PNG signature bytes that is oversized, truncated, malformed,
    missing ``IDAT``/``IEND``, or exceeds ``MAX_PNG_CHUNKS`` raises ``ValueError`` so callers never
    fall back to opening an unsanitized PNG with Pillow.
    """
    total_size = blob_path.stat().st_size
    with open(blob_path, "rb") as fh:
        sig = fh.read(8)
        if sig != PNG_SIGNATURE:
            if sig.startswith(b"\x89PNG"):
                raise ValueError("Unsupported, truncated, or corrupted PNG image")
            return None
        if total_size < 33 or total_size > _MAX_PNG_SANITIZE_BYTES:
            raise ValueError("Unsupported, truncated, or corrupted PNG image")
        head = sig + fh.read(25)
        if len(head) < 33 or head[12:16] != b"IHDR":
            raise ValueError("Unsupported, truncated, or corrupted PNG image")
        ihdr_len = struct.unpack(">I", head[8:12])[0]
        if ihdr_len != 13:
            raise ValueError("Unsupported, truncated, or corrupted PNG image")
        w, h = struct.unpack(">II", head[16:24])
        if w <= 0 or h <= 0 or w > MAX_IMAGE_DIMENSION or h > MAX_IMAGE_DIMENSION or (w * h) > MAX_IMAGE_PIXELS:
            raise ValueError(
                f"Image dimensions ({w}x{h}) exceed safe forensics bounds ({MAX_IMAGE_DIMENSION}x{MAX_IMAGE_DIMENSION})"
            )

        out = io.BytesIO()
        out.write(PNG_SIGNATURE)
        fh.seek(8)
        pos = 8
        chunks_seen = 0
        saw_idat = False
        saw_iend = False
        while True:
            if chunks_seen >= MAX_PNG_CHUNKS:
                raise ValueError(f"PNG exceeds {MAX_PNG_CHUNKS}-chunk safety limit")
            hdr = fh.read(8)
            if len(hdr) < 8:
                raise ValueError("Unsupported, truncated, or corrupted PNG image")
            chunks_seen += 1
            c_len = struct.unpack(">I", hdr[:4])[0]
            c_type = hdr[4:8]
            end_pos = pos + 12 + c_len
            if c_len > 0x7FFFFFFF or end_pos > total_size:
                raise ValueError("Unsupported, truncated, or corrupted PNG image")
            if c_type == b"IDAT":
                saw_idat = True
            keep = c_type in _ALLOWED_PNG_PIXEL_CHUNKS
            if keep:
                out.write(hdr)
            remaining = c_len + 4  # chunk data + CRC
            while remaining > 0:
                piece = fh.read(min(65_536, remaining))
                if not piece:
                    raise ValueError("Unsupported, truncated, or corrupted PNG image")
                if keep:
                    out.write(piece)
                remaining -= len(piece)
            pos = end_pos
            if c_type == b"IEND":
                saw_iend = True
                break

    if not saw_iend or not saw_idat:
        raise ValueError("Unsupported, truncated, or corrupted PNG image")
    out.seek(0)
    return out


def _strip_png_ancillary_metadata_bytes(blob_path: Path) -> bytes | None:
    """Return a metadata-stripped byte copy of a PNG, or ``None`` if the file is not a PNG."""
    stream = _build_stripped_png_stream(blob_path)
    return stream.getvalue() if stream is not None else None


def _open_bounded_image(blob_path: Path) -> Image.Image:
    """Open an image while enforcing <=4096x4096, <=16 MP, and PNG ancillary-chunk bomb immunity."""
    stripped_stream = _build_stripped_png_stream(blob_path)
    source: Path | io.BytesIO = stripped_stream if stripped_stream is not None else blob_path
    try:
        img = Image.open(source)
    except (Image.DecompressionBombError, Image.DecompressionBombWarning) as exc:
        raise ValueError("Image exceeds 16,000,000-pixel decompression bomb safety limit") from exc
    except Exception as exc:
        raise ValueError("Unsupported, truncated, or corrupted image artifact") from exc

    w, h = img.size
    if w <= 0 or h <= 0 or w > MAX_IMAGE_DIMENSION or h > MAX_IMAGE_DIMENSION or (w * h) > MAX_IMAGE_PIXELS:
        img.close()
        raise ValueError(
            f"Image dimensions ({w}x{h}) exceed safe forensics bounds ({MAX_IMAGE_DIMENSION}x{MAX_IMAGE_DIMENSION})"
        )
    return img


def inspect_png_chunks(
    blob_path: Path,
    *,
    compiled_custom: re.Pattern[str] | None = None,
) -> tuple[dict[str, Any], list[str]]:
    """Walk PNG chunks, verify CRC32 checksums, and safely decode/redact text chunks."""
    total_size = blob_path.stat().st_size
    raw_candidates: list[str] = []
    deadline = time.monotonic() + 1.0

    def _collect(text: str) -> None:
        if len(raw_candidates) >= 50 or time.monotonic() >= deadline:
            return
        for cand in extract_flag_candidates(text, compiled_custom=compiled_custom):
            if cand not in raw_candidates:
                raw_candidates.append(cand)
                if len(raw_candidates) >= 50:
                    break

    with open(blob_path, "rb") as fh:
        sig = fh.read(8)
        if sig != PNG_SIGNATURE:
            raise ValueError("File does not start with a valid 8-byte PNG signature")

        chunks: list[dict[str, Any]] = []
        offset = 8
        ihdr_info: dict[str, Any] | None = None
        iend_offset: int | None = None
        truncated_file = False
        chunks_capped = False

        while offset < total_size:
            if len(chunks) >= MAX_PNG_CHUNKS:
                chunks_capped = True
                break
            fh.seek(offset)
            hdr = fh.read(8)
            if len(hdr) < 8:
                truncated_file = True
                break
            c_len, c_type_bytes = struct.unpack(">I4s", hdr)
            c_type = c_type_bytes.decode("latin-1", errors="replace")

            if offset + 12 + c_len > total_size:
                chunks.append(
                    {
                        "index": len(chunks),
                        "offset": offset,
                        "offset_hex": f"0x{offset:08x}",
                        "type": redact_flags_in_text(c_type, compiled_custom=compiled_custom),
                        "length": c_len,
                        "crc_valid": False,
                        "error": "Chunk length extends past EOF (truncated PNG)",
                    }
                )
                truncated_file = True
                break

            # Stream CRC computation in 64 KiB pieces so large IDAT chunks stay bounded in RAM
            crc_val = zlib.crc32(c_type_bytes)
            rem = c_len
            sample_data = bytearray()
            while rem > 0:
                piece = fh.read(min(rem, 65_536))
                if not piece:
                    truncated_file = True
                    break
                crc_val = zlib.crc32(piece, crc_val)
                if len(sample_data) < 65_536:
                    need = 65_536 - len(sample_data)
                    sample_data.extend(piece[:need])
                rem -= len(piece)

            crc_bytes = fh.read(4)
            if len(crc_bytes) < 4:
                truncated_file = True
                break
            expected_crc = struct.unpack(">I", crc_bytes)[0]
            computed_crc = crc_val & 0xFFFFFFFF
            crc_ok = expected_crc == computed_crc

            entry: dict[str, Any] = {
                "index": len(chunks),
                "offset": offset,
                "offset_hex": f"0x{offset:08x}",
                "type": c_type if c_type.isalpha() and c_type.isascii() else "[NON_STANDARD_CHUNK]",
                "critical": bool(c_type_bytes[0] & 0x20 == 0),
                "length": c_len,
                "expected_crc_hex": f"0x{expected_crc:08x}",
                "computed_crc_hex": f"0x{computed_crc:08x}",
                "crc_valid": crc_ok,
            }

            raw_sample = bytes(sample_data)
            if c_type == "IHDR" and len(raw_sample) >= 13:
                w, h, bd, ct, comp, flt, interlace = struct.unpack(">IIBBBBB", raw_sample[:13])
                ihdr_info = {
                    "width": w,
                    "height": h,
                    "bit_depth": bd,
                    "color_type": ct,
                    "compression": comp,
                    "filter": flt,
                    "interlace": interlace,
                    "crc_valid": crc_ok,
                }
                entry["ihdr"] = ihdr_info
            elif c_type == "iCCP" and raw_sample:
                nul_pos = raw_sample.find(b"\x00")
                if nul_pos != -1:
                    raw_prof_name = raw_sample[:nul_pos].decode("latin-1", errors="replace")
                    _collect(raw_prof_name)
            elif c_type in ("tEXt", "zTXt", "iTXt") and raw_sample:
                nul_pos = raw_sample.find(b"\x00")
                if nul_pos != -1:
                    raw_kw = raw_sample[:nul_pos].decode("latin-1", errors="replace")
                    _collect(raw_kw)
                    safe_kw = (
                        raw_kw
                        if (
                            raw_kw.lower() in _SAFE_PNG_TEXT_KEYWORDS
                            and redact_flags_in_text(raw_kw, compiled_custom=compiled_custom) == raw_kw
                        )
                        else _REDACTED_METADATA_KEY
                    )
                    rest = raw_sample[nul_pos + 1 :]
                    text_trunc = c_len > len(raw_sample)
                    payload = b""
                    if c_type == "tEXt":
                        payload = rest
                    elif c_type == "zTXt" and len(rest) >= 1 and rest[0] == 0:
                        try:
                            payload, inf_trunc = _bounded_zlib_inflate(rest[1:], MAX_ZTXT_INFLATE_BYTES)
                            text_trunc = text_trunc or inf_trunc
                        except zlib.error:
                            text_trunc = True
                    elif c_type == "iTXt" and len(rest) >= 2:
                        comp_flag = rest[0]
                        comp_method = rest[1]
                        # Skip language_tag\0 and translated_keyword\0
                        p1 = rest.find(b"\x00", 2)
                        p2 = rest.find(b"\x00", p1 + 1) if p1 != -1 else -1
                        payload_part = rest[p2 + 1 :] if p2 != -1 else b""
                        if p2 == -1 or comp_method != 0 or comp_flag not in (0, 1):
                            text_trunc = True
                        elif comp_flag == 1:
                            try:
                                payload, inf_trunc = _bounded_zlib_inflate(payload_part, MAX_ZTXT_INFLATE_BYTES)
                                text_trunc = text_trunc or inf_trunc
                            except zlib.error:
                                text_trunc = True
                        else:
                            payload = payload_part
                    else:
                        text_trunc = True

                    entry["text_keyword"] = safe_kw
                    entry["text_value"], entry["text_truncated"] = redact_image_metadata(
                        payload,
                        compiled_custom=compiled_custom,
                        collect_flags_fn=_collect,
                        trailing_truncated=text_trunc,
                        max_output_chars=4096,
                        deadline=deadline,
                    )

            chunks.append(entry)
            offset += 12 + c_len
            if c_type == "IEND":
                iend_offset = offset
                break

    trailing_bytes = (total_size - iend_offset) if (iend_offset is not None and iend_offset < total_size) else 0
    invalid_crc_count = sum(1 for c in chunks if not c.get("crc_valid", True))

    return (
        {
            "mode": "png_chunks",
            "total_size": total_size,
            "ihdr": ihdr_info,
            "chunk_count": len(chunks),
            "chunks_capped": chunks_capped,
            "truncated_file": truncated_file,
            "invalid_crc_count": invalid_crc_count,
            "trailing_bytes_after_iend": trailing_bytes,
            "chunks": chunks,
            "limitations": (
                "Inspects up to 512 PNG chunks with bounded 64 KiB zTXt/iTXt decompression; "
                "non-standard text keywords and detected flags are redacted fail-closed."
            ),
        },
        raw_candidates,
    )


def repair_png_ihdr_preview(
    blob_path: Path,
    *,
    compiled_custom: re.Pattern[str] | None = None,
    budget_seconds: float = 1.0,
) -> tuple[dict[str, Any], list[str]]:
    """Non-destructively recover corrupted PNG IHDR dimensions via CRC32 / IDAT stride and render a clean preview."""
    deadline = time.monotonic() + max(0.1, budget_seconds)
    total_size = blob_path.stat().st_size
    if total_size < 33 or total_size > _MAX_PNG_SANITIZE_BYTES:
        raise ValueError("Unsupported, truncated, or corrupted PNG image")

    idat_parts: list[bytes] = []
    idat_chunks_raw: list[bytes] = []
    idat_total_bytes = 0
    plte_chunk_raw: bytes = b""
    chunks_seen = 0
    saw_iend = False

    with open(blob_path, "rb") as fh:
        head = fh.read(33)
        if len(head) < 33 or not head.startswith(PNG_SIGNATURE) or head[12:16] != b"IHDR":
            raise ValueError("File is not a PNG with a standard IHDR header at offset 8")
        ihdr_len = struct.unpack(">I", head[8:12])[0]
        if ihdr_len != 13:
            raise ValueError(f"Unexpected IHDR chunk length ({ihdr_len}); expected 13")
        ihdr_data = head[16:29]
        stored_crc = struct.unpack(">I", head[29:33])[0]

        pos = 33
        chunks_seen = 1  # IHDR counted as chunk #1
        fh.seek(33)
        while pos < total_size:
            if chunks_seen >= MAX_PNG_CHUNKS:
                raise ValueError(f"PNG exceeds {MAX_PNG_CHUNKS}-chunk safety limit")
            hdr = fh.read(8)
            if len(hdr) < 8:
                raise ValueError("Unsupported, truncated, or corrupted PNG image")
            chunks_seen += 1
            c_len = struct.unpack(">I", hdr[:4])[0]
            c_type = hdr[4:8]
            end_pos = pos + 12 + c_len
            if c_len > 0x7FFFFFFF or end_pos > total_size:
                raise ValueError("Unsupported, truncated, or corrupted PNG image")
            if c_type == b"IDAT":
                if idat_total_bytes + c_len > _MAX_PNG_SANITIZE_BYTES:
                    raise ValueError("PNG IDAT compressed data exceeds safety limit")
                c_body = fh.read(c_len)
                c_crc = fh.read(4)
                if len(c_body) < c_len or len(c_crc) < 4:
                    raise ValueError("Unsupported, truncated, or corrupted PNG image")
                idat_parts.append(c_body)
                idat_chunks_raw.append(hdr + c_body + c_crc)
                idat_total_bytes += c_len
            elif c_type == b"PLTE" and not plte_chunk_raw and c_len <= 768:
                c_body = fh.read(c_len)
                c_crc = fh.read(4)
                if len(c_body) < c_len or len(c_crc) < 4:
                    raise ValueError("Unsupported, truncated, or corrupted PNG image")
                plte_chunk_raw = hdr + c_body + c_crc
            elif c_type == b"IEND":
                if len(fh.read(c_len + 4)) < c_len + 4:
                    raise ValueError("Unsupported, truncated, or corrupted PNG image")
                saw_iend = True
                break
            else:
                fh.seek(end_pos)
            pos = end_pos

    if not saw_iend:
        raise ValueError("Unsupported, truncated, or corrupted PNG image")
    orig_w, orig_h, bit_depth, color_type, comp, flt, interlace = struct.unpack(">IIBBBBB", ihdr_data)
    tail_5 = ihdr_data[8:13]
    current_crc = zlib.crc32(b"IHDR" + ihdr_data) & 0xFFFFFFFF
    crc_already_valid = current_crc == stored_crc

    if not idat_parts:
        raise ValueError("PNG contains no IDAT image data chunks")

    recovered_w: int | None = None
    recovered_h: int | None = None
    method_used = "already_valid"
    iterations = 0
    budget_exhausted = False

    base_crc = zlib.crc32(b"IHDR")

    def _check_pair(cand_w: int, cand_h: int) -> bool:
        nonlocal iterations
        iterations += 1
        if cand_w <= 0 or cand_h <= 0 or cand_w > MAX_IMAGE_DIMENSION or cand_h > MAX_IMAGE_DIMENSION:
            return False
        if (cand_w * cand_h) > MAX_IMAGE_PIXELS:
            return False
        cand_bytes = struct.pack(">II", cand_w, cand_h) + tail_5
        return (zlib.crc32(cand_bytes, base_crc) & 0xFFFFFFFF) == stored_crc

    if crc_already_valid and 1 <= orig_w <= MAX_IMAGE_DIMENSION and 1 <= orig_h <= MAX_IMAGE_DIMENSION:
        recovered_w, recovered_h = orig_w, orig_h

    if recovered_w is None:
        # 1. Single-axis sweep keeping original width or original height
        if 1 <= orig_w <= MAX_IMAGE_DIMENSION:
            for h_cand in range(1, MAX_IMAGE_DIMENSION + 1):
                if _check_pair(orig_w, h_cand):
                    recovered_w, recovered_h = orig_w, h_cand
                    method_used = "crc32_height_sweep"
                    break
        if recovered_w is None and 1 <= orig_h <= MAX_IMAGE_DIMENSION:
            for w_cand in range(1, MAX_IMAGE_DIMENSION + 1):
                if _check_pair(w_cand, orig_h):
                    recovered_w, recovered_h = w_cand, orig_h
                    method_used = "crc32_width_sweep"
                    break

    if recovered_w is None:
        # 2. Bounded 2D CRC32 sweep (<= 500,000 iterations & cooperative 1.0s monotonic budget)
        for w_cand in range(1, 2049):
            if time.monotonic() >= deadline or iterations >= MAX_IHDR_CRC_ITERATIONS:
                budget_exhausted = True
                break
            for h_cand in range(1, 2049):
                if iterations >= MAX_IHDR_CRC_ITERATIONS:
                    budget_exhausted = True
                    break
                if _check_pair(w_cand, h_cand):
                    recovered_w, recovered_h = w_cand, h_cand
                    method_used = "crc32_2d_sweep"
                    break
            if recovered_w is not None:
                break

    # 3. IDAT decompressed scanline-length inference (handles tampered height where CRC was recomputed)
    channels_map = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
    ch_count = channels_map.get(color_type)
    if interlace == 0 and ch_count is not None:
        try:
            inflated, inf_trunc = _bounded_zlib_inflate(b"".join(idat_parts), MAX_IDAT_INFLATE_BYTES)
            if not inf_trunc and len(inflated) > 0:
                if recovered_w is not None and recovered_h is not None:
                    stride = ((recovered_w * ch_count * bit_depth) + 7) // 8 + 1
                    if stride > 1 and len(inflated) % stride == 0:
                        true_h = len(inflated) // stride
                        if true_h != recovered_h and 1 <= true_h <= MAX_IMAGE_DIMENSION and (recovered_w * true_h) <= MAX_IMAGE_PIXELS:
                            recovered_h = true_h
                            method_used = "idat_scanline_height_recovery"
                elif 1 <= orig_w <= MAX_IMAGE_DIMENSION:
                    stride = ((orig_w * ch_count * bit_depth) + 7) // 8 + 1
                    if stride > 1 and len(inflated) % stride == 0:
                        true_h = len(inflated) // stride
                        if 1 <= true_h <= MAX_IMAGE_DIMENSION and (orig_w * true_h) <= MAX_IMAGE_PIXELS:
                            recovered_w, recovered_h = orig_w, true_h
                            method_used = "idat_scanline_height_recovery"
        except Exception:
            pass

    raw_candidates: list[str] = []
    preview_url: str | None = None
    prev_w: int | None = None
    prev_h: int | None = None
    repaired_ihdr_hex: str | None = None
    repaired_crc_hex: str | None = None

    if recovered_w is not None and recovered_h is not None:
        new_ihdr_body = struct.pack(">II", recovered_w, recovered_h) + tail_5
        new_crc = zlib.crc32(b"IHDR" + new_ihdr_body) & 0xFFFFFFFF
        repaired_ihdr_hex = new_ihdr_body.hex()
        repaired_crc_hex = f"0x{new_crc:08x}"
        iend_crc = zlib.crc32(b"IEND") & 0xFFFFFFFF
        repaired_png = (
            PNG_SIGNATURE
            + struct.pack(">I4s", 13, b"IHDR")
            + new_ihdr_body
            + struct.pack(">I", new_crc)
            + plte_chunk_raw
            + b"".join(idat_chunks_raw)
            + struct.pack(">I4sI", 0, b"IEND", iend_crc)
        )
        try:
            with Image.open(io.BytesIO(repaired_png)) as rep_img:
                guard = _PreviewGuard(deadline, compiled_custom, raw_candidates)
                clean_pil, _ = guard.preview(rep_img, max_dim=MAX_BITPLANE_PREVIEW_DIM)
                budget_exhausted |= guard.expired()
                preview_url, prev_w, prev_h = _encode_clean_ephemeral_png(
                    clean_pil, max_dim=MAX_BITPLANE_PREVIEW_DIM
                )
        except Exception:
            preview_url = None

    return (
        {
            "mode": "ihdr_repair",
            "original_width": orig_w,
            "original_height": orig_h,
            "stored_ihdr_crc_hex": f"0x{stored_crc:08x}",
            "computed_original_crc_hex": f"0x{current_crc:08x}",
            "ihdr_crc_valid": crc_already_valid,
            "repair_succeeded": recovered_w is not None and recovered_h is not None,
            "recovery_method": method_used if recovered_w is not None else "unrecovered",
            "recovered_width": recovered_w,
            "recovered_height": recovered_h,
            "repaired_ihdr_data_hex": repaired_ihdr_hex,
            "repaired_ihdr_crc_hex": repaired_crc_hex,
            "crc_iterations_tested": iterations,
            "budget_exhausted": budget_exhausted,
            "preview_width": prev_w,
            "preview_height": prev_h,
            "preview_data_url": preview_url,
            "visual_redaction_limitation": VISUAL_REDACTION_LIMITATION,
            "limitations": (
                "Non-destructive in-memory IHDR repair (never modifies the stored blob). "
                "Cooperative 1.0s / 500,000-pair CRC32 search budget; strips all ancillary metadata chunks."
            ),
        },
        raw_candidates,
    )


def run_image_forensics(
    blob_path: Path,
    *,
    mode: str,
    channel: str = "R",
    channels: str = "RGB",
    bit_plane: int = 0,
    bit_order: str = "msb_first",
    pixel_order: str = "row_major",
    max_output_bytes: int = 4096,
    max_frames: int = 16,
    flag_regex: str | None = None,
    compiled_custom: re.Pattern[str] | None = None,
) -> tuple[dict[str, Any], list[str]]:
    """Dispatch bounded image forensics and steganography operations."""
    resolved_custom = (
        compiled_custom
        if compiled_custom is not None
        else (compile_safe_flag_regex(flag_regex) if flag_regex and flag_regex.strip() else None)
    )

    if mode == "png_chunks":
        return inspect_png_chunks(blob_path, compiled_custom=resolved_custom)
    if mode == "ihdr_repair":
        return repair_png_ihdr_preview(blob_path, compiled_custom=resolved_custom)

    if mode == "bit_plane":
        if bit_plane < 0 or bit_plane > 7:
            raise ValueError("bit_plane must be between 0 and 7")
        raw_candidates: list[str] = []
        guard = _PreviewGuard(time.monotonic() + 1.0, resolved_custom, raw_candidates)
        with _open_bounded_image(blob_path) as img:
            fmt = img.format or "IMAGE"
            orig_mode = img.mode
            w, h = img.size
            plane_img, digital_scrubbed = guard.preview(
                img, max_dim=MAX_BITPLANE_PREVIEW_DIM, channel=channel, bit_plane=bit_plane,
            )
        ones_ratio = guard.ones_ratio
        data_url, prev_w, prev_h = _encode_clean_ephemeral_png(
            plane_img, max_dim=MAX_BITPLANE_PREVIEW_DIM
        )
        return (
            {
                "mode": "bit_plane",
                "image_meta": {"format": fmt, "width": w, "height": h, "color_mode": orig_mode},
                "channel": channel,
                "bit_plane": bit_plane,
                "ones_ratio": round(ones_ratio, 6),
                "digital_lsb_flags_scrubbed": digital_scrubbed,
                "budget_exhausted": guard.expired(),
                "preview_width": prev_w,
                "preview_height": prev_h,
                "preview_data_url": data_url,
                "visual_redaction_limitation": VISUAL_REDACTION_LIMITATION,
                "limitations": "Images capped at 4096x4096 (16 MP); previews downscaled to <=512x512 NEAREST.",
            },
            raw_candidates,
        )

    if mode == "lsb_extract":
        if bit_plane < 0 or bit_plane > 7:
            raise ValueError("bit_plane must be between 0 and 7")
        capped_out = max(64, min(max_output_bytes, MAX_LSB_EXTRACT_BYTES))
        ch_map = {
            "R": [0],
            "G": [1],
            "B": [2],
            "RGB": [0, 1, 2],
            "RGBA": [0, 1, 2, 3],
            "BGR": [2, 1, 0],
        }
        indices = ch_map.get(channels)
        if indices is None:
            raise ValueError(f"Unsupported channels selection '{channels}'")

        with _open_bounded_image(blob_path) as img:
            fmt = img.format or "IMAGE"
            orig_mode = img.mode
            w, h = img.size
            rgba = np.asarray(img.convert("RGBA"), dtype=np.uint8)

        if pixel_order == "column_major":
            rgba = np.transpose(rgba, (1, 0, 2))
        elif pixel_order != "row_major":
            raise ValueError(f"Unsupported pixel_order '{pixel_order}'")

        selected = rgba[:, :, indices].reshape(-1)
        total_avail_bits = int(selected.size)
        needed_bits = capped_out * 8
        prof = _build_custom_profile(flag_regex, resolved_custom)
        lookahead_bytes = max(1_024, prof.max_utf16_bytes if prof is not None else 0)
        scan_bits_len = min(total_avail_bits, (capped_out + lookahead_bytes) * 8)
        bitorder_np = "big" if bit_order == "msb_first" else "little"
        bits = ((selected[:scan_bits_len] >> bit_plane) & 1).astype(np.uint8)
        packed_full = bytearray(np.packbits(bits, bitorder=bitorder_np).tobytes())

        # If an unbounded custom '+'/'{m,}' regex is active and packed_full ends inside allowed token bytes,
        # extend LSB packing forward up to bounded image bits so closing delimiters are never sliced off.
        if (
            prof is not None
            and prof.is_unbounded
            and scan_bits_len < total_avail_bits
            and packed_full
            and _byte_in_unbounded_run(bytes(packed_full), len(packed_full) - 1, prof.allowed_ascii_bytes)
        ):
            max_ext_bits = min(total_avail_bits, scan_bits_len + (262_144 * 8))
            cur_bit = scan_bits_len
            while cur_bit < max_ext_bits:
                step_bits = min(65_536, max_ext_bits - cur_bit)
                lookahead_bits = min(16, max(0, total_avail_bits - (cur_bit + step_bits)))
                ext_with_ctx = np.packbits(
                    ((selected[cur_bit : cur_bit + step_bits + lookahead_bits] >> bit_plane) & 1).astype(
                        np.uint8
                    ),
                    bitorder=bitorder_np,
                ).tobytes()
                step_bytes = (step_bits + 7) // 8
                ext_b = ext_with_ctx[:step_bytes]
                tail = bytes(packed_full[-2:])
                pos = _extend_unbounded_run_right(
                    tail + ext_with_ctx, len(tail), len(tail) + len(ext_b), prof
                ) - len(tail)
                packed_full.extend(ext_b[: pos + 1])
                cur_bit += step_bits
                if pos < len(ext_b):
                    break
            scan_bits_len = cur_bit

        hit_stream_end = scan_bits_len < total_avail_bits and bool(
            prof is not None
            and prof.is_unbounded
            and packed_full
            and _byte_in_unbounded_run(bytes(packed_full), len(packed_full) - 1, prof.allowed_ascii_bytes)
        )
        red = redact_flags_in_bytes(
            bytes(packed_full),
            compiled_custom=resolved_custom,
            trailing_truncated=hit_stream_end,
        )
        safe_bytes = red.redacted_bytes[:capped_out]
        printable_count = sum(1 for b in safe_bytes if 32 <= b < 127 or b in (9, 10, 13))
        printable_ratio = round(printable_count / max(1, len(safe_bytes)), 4)
        utf8_preview = "".join(chr(b) if 32 <= b < 127 or b in (9, 10) else "." for b in safe_bytes[:2048])

        return (
            {
                "mode": "lsb_extract",
                "image_meta": {"format": fmt, "width": w, "height": h, "color_mode": orig_mode},
                "channels": channels,
                "bit_plane": bit_plane,
                "bit_order": bit_order,
                "pixel_order": pixel_order,
                "extracted_bytes_count": len(safe_bytes),
                "truncated": total_avail_bits > needed_bits,
                "printable_ratio": printable_ratio,
                "redacted_spans_count": red.redacted_spans_count,
                "utf8_preview": utf8_preview,
                "hex_preview": safe_bytes[:512].hex(),
                "hex_lines": format_hex_lines(safe_bytes[:256], base_offset=0),
                "limitations": (
                    f"Extracts up to {MAX_LSB_EXTRACT_BYTES} bytes per query; detected flags are vaulted "
                    "and overwritten with '*' prior to response serialization."
                ),
            },
            red.flag_candidates,
        )

    if mode == "palette":
        with _open_bounded_image(blob_path) as img:
            fmt = img.format or "IMAGE"
            orig_mode = img.mode
            w, h = img.size
            pal_raw = img.getpalette() if orig_mode == "P" else None
            if pal_raw:
                pal_bytes = bytes(pal_raw[:768])
                red = redact_flags_in_bytes(pal_bytes, compiled_custom=resolved_custom)
                safe_pal = red.redacted_bytes
                colors = [
                    {
                        "index": i // 3,
                        "r": safe_pal[i],
                        "g": safe_pal[i + 1],
                        "b": safe_pal[i + 2],
                        "hex": f"#{safe_pal[i]:02x}{safe_pal[i + 1]:02x}{safe_pal[i + 2]:02x}",
                    }
                    for i in range(0, len(safe_pal) - 2, 3)
                ]
                return (
                    {
                        "mode": "palette",
                        "image_meta": {"format": fmt, "width": w, "height": h, "color_mode": orig_mode},
                        "has_palette": True,
                        "palette_entries": len(colors),
                        "redacted_spans_count": red.redacted_spans_count,
                        "colors": colors[:256],
                        "limitations": "Inspects up to 256 indexed RGB palette entries and scrubs embedded ASCII flags.",
                    },
                    red.flag_candidates,
                )
            return (
                {
                    "mode": "palette",
                    "image_meta": {"format": fmt, "width": w, "height": h, "color_mode": orig_mode},
                    "has_palette": False,
                    "palette_entries": 0,
                    "redacted_spans_count": 0,
                    "colors": [],
                    "limitations": "Image does not use an indexed ('P') color palette.",
                },
                [],
            )

    if mode == "gif_frames":
        capped_frames = max(1, min(max_frames, MAX_GIF_FRAMES))
        deadline = time.monotonic() + 1.0
        budget_exhausted = False
        raw_candidates = []
        frames_out: list[dict[str, Any]] = []

        def _collect_comment(text: str) -> None:
            if len(raw_candidates) >= 50:
                return
            for cand in extract_flag_candidates(text, compiled_custom=resolved_custom):
                if cand not in raw_candidates:
                    raw_candidates.append(cand)
                    if len(raw_candidates) >= 50:
                        break

        with _open_bounded_image(blob_path) as img:
            if (img.format or "").upper() != "GIF":
                raise ValueError("gif_frames mode requires a GIF image artifact")
            # PIL.n_frames scans the whole GIF before the frame/deadline check.
            guard = _PreviewGuard(deadline, resolved_custom, raw_candidates)
            total_frames = 0
            w, h = img.size
            for idx in range(capped_frames + 1):
                if guard.expired():
                    budget_exhausted = True
                    break
                try:
                    img.seek(idx)
                except EOFError:
                    break
                total_frames += 1
                if idx == capped_frames:
                    break
                if max(img.size) > MAX_IMAGE_DIMENSION or img.width * img.height > MAX_IMAGE_PIXELS:
                    raise ValueError("GIF frame exceeds safe image dimensions")
                comment_raw = img.info.get("comment", b"")
                if not isinstance(comment_raw, (str, bytes)):
                    comment_raw = ""
                safe_comment, _ = redact_image_metadata(
                    comment_raw,
                    compiled_custom=resolved_custom,
                    collect_flags_fn=_collect_comment,
                    max_output_chars=1024,
                    deadline=deadline,
                )

                frame_rgba, _ = guard.preview(img, max_dim=MAX_GIF_THUMB_DIM)
                budget_exhausted |= guard.expired()
                thumb_url, tw, th = _encode_clean_ephemeral_png(frame_rgba, max_dim=MAX_GIF_THUMB_DIM)
                frames_out.append(
                    {
                        "frame_index": idx,
                        "duration_ms": int(img.info.get("duration", 0) or 0),
                        "disposal": int(getattr(img, "disposal_method", 0) or 0),
                        "comment": safe_comment,
                        "preview_width": tw,
                        "preview_height": th,
                        "preview_data_url": thumb_url,
                    }
                )

        return (
            {
                "mode": "gif_frames",
                "width": w,
                "height": h,
                "total_frames": total_frames,
                "returned_frames": len(frames_out),
                "truncated": budget_exhausted or total_frames > len(frames_out),
                "total_frames_is_lower_bound": budget_exhausted or total_frames > len(frames_out),
                "budget_exhausted": budget_exhausted,
                "frames": frames_out,
                "visual_redaction_limitation": VISUAL_REDACTION_LIMITATION,
                "limitations": "Up to 32 GIF frames (<=256x256, 1.0s). Frame count is a lower bound when truncated.",
            },
            raw_candidates,
        )

    raise ValueError(f"Unsupported image forensics mode: '{mode}'")
