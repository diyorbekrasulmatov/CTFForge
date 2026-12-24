"""Clean-room RIFF/WAV audio metadata, channel waveform envelope, and STFT spectrogram engine."""

from __future__ import annotations

import base64
import io
import math
import re
import struct
from pathlib import Path
from typing import Any

import numpy as np
from PIL import Image

from engines.forensics.image_stego import VISUAL_REDACTION_LIMITATION
from engines.forensics.redaction import format_hex_lines, redact_flags_in_bytes, redact_forensics_text
from engines.flags import compile_safe_flag_regex, extract_flag_candidates, redact_flags_in_text

try:
    from scipy.signal import spectrogram as _scipy_spectrogram
except ImportError:  # pragma: no cover
    _scipy_spectrogram = None  # type: ignore[assignment]

MAX_WAV_FILE_BYTES = 25 * 1024 * 1024  # 25 MiB
MAX_RIFF_CHUNKS = 128
MAX_AUDIO_CHANNELS = 8
MAX_DURATION_WINDOW_SEC = 60.0
MAX_SAMPLES_PER_CHANNEL = 2_880_000  # 60s @ 48 kHz
MAX_AUDIO_LSB_BYTES = 16_384
_LSB_LOOKAHEAD_BYTES = 1_024
SPECTROGRAM_WIDTH = 800
SPECTROGRAM_HEIGHT = 320


class UnsupportedAudioFormatError(ValueError):
    """Raised when an audio file is not an uncompressed PCM / IEEE-float RIFF/WAVE stream."""


def _build_lut(colormap: str) -> np.ndarray:
    """Construct a deterministic 256x3 uint8 RGB lookup table without matplotlib."""
    x = np.linspace(0.0, 1.0, 256)
    if colormap == "grayscale":
        g = np.clip(np.round(x * 255.0), 0, 255).astype(np.uint8)
        return np.stack([g, g, g], axis=1)
    if colormap == "magma":
        stops = np.array(
            [
                [0, 0, 4],
                [59, 15, 112],
                [140, 41, 129],
                [222, 73, 104],
                [254, 159, 109],
                [252, 253, 191],
            ],
            dtype=np.float64,
        )
    else:  # viridis
        stops = np.array(
            [
                [68, 1, 84],
                [59, 82, 139],
                [33, 145, 140],
                [94, 201, 98],
                [253, 231, 37],
            ],
            dtype=np.float64,
        )
    stop_x = np.linspace(0.0, 1.0, stops.shape[0])
    r = np.interp(x, stop_x, stops[:, 0])
    g = np.interp(x, stop_x, stops[:, 1])
    b = np.interp(x, stop_x, stops[:, 2])
    return np.clip(np.round(np.stack([r, g, b], axis=1)), 0, 255).astype(np.uint8)


def _parse_riff_wave(
    blob_path: Path,
    *,
    compiled_custom: re.Pattern[str] | None,
) -> tuple[dict[str, Any], list[str]]:
    """Parse RIFF/WAVE container chunks safely without trusting declared sizes."""
    file_size = blob_path.stat().st_size
    if file_size < 44:
        raise UnsupportedAudioFormatError("File is too small to be a valid RIFF/WAVE audio artifact")
    if file_size > MAX_WAV_FILE_BYTES:
        raise ValueError(f"WAV file size ({file_size} B) exceeds {MAX_WAV_FILE_BYTES}-byte safety limit")

    raw_candidates: list[str] = []

    def _collect(text: str) -> None:
        for c in extract_flag_candidates(text, compiled_custom=compiled_custom):
            if c not in raw_candidates:
                raw_candidates.append(c)

    with open(blob_path, "rb") as fh:
        hdr = fh.read(12)
        if len(hdr) < 12 or hdr[:4] != b"RIFF" or hdr[8:12] != b"WAVE":
            raise UnsupportedAudioFormatError(
                "Unsupported audio container (only RIFF/WAVE PCM/Float is supported offline; ffmpeg is not installed)"
            )
        declared_riff_end = 8 + struct.unpack("<I", hdr[4:8])[0]

        pos = 12
        chunks: list[dict[str, Any]] = []
        fmt_info: dict[str, Any] | None = None
        data_offset: int | None = None
        data_size: int = 0
        info_tags: dict[str, str] = {}

        while pos + 8 <= min(file_size, max(12, declared_riff_end)) and len(chunks) < MAX_RIFF_CHUNKS:
            fh.seek(pos)
            ch_hdr = fh.read(8)
            if len(ch_hdr) < 8:
                break
            cid_bytes, csize = struct.unpack("<4sI", ch_hdr)
            cid = cid_bytes.decode("latin-1", errors="replace")
            body_start = pos + 8
            avail_body = max(0, file_size - body_start)
            bounded_body_len = min(csize, avail_body)
            is_truncated = csize > avail_body

            safe_cid = cid if (cid.isprintable() and cid.isascii()) else "[CHUNK]"
            chunks.append(
                {
                    "id": redact_flags_in_text(safe_cid, compiled_custom=compiled_custom),
                    "offset": pos,
                    "offset_hex": f"0x{pos:08x}",
                    "declared_size": csize,
                    "available_size": bounded_body_len,
                    "truncated": is_truncated,
                }
            )

            if cid_bytes == b"fmt " and bounded_body_len >= 16:
                fmt_buf = fh.read(min(bounded_body_len, 40))
                fmt_code, channels, sample_rate, byte_rate, block_align, bits = struct.unpack(
                    "<HHIIHH", fmt_buf[:16]
                )
                if fmt_code == 0xFFFE and len(fmt_buf) >= 40:
                    # WAVE_FORMAT_EXTENSIBLE subformat code in first 2 bytes of SubFormat GUID
                    fmt_code = struct.unpack("<H", fmt_buf[24:26])[0]
                fmt_info = {
                    "format_code": fmt_code,
                    "format_name": {1: "PCM", 3: "IEEE_FLOAT"}.get(fmt_code, f"UNSUPPORTED_{fmt_code}"),
                    "channels": channels,
                    "sample_rate_hz": sample_rate,
                    "byte_rate": byte_rate,
                    "block_align": block_align,
                    "bits_per_sample": bits,
                }
            elif cid_bytes == b"data" and data_offset is None:
                data_offset = body_start
                data_size = bounded_body_len
            elif cid_bytes == b"LIST" and bounded_body_len >= 4:
                list_buf = fh.read(min(bounded_body_len, 65_536))
                list_capped = bounded_body_len > len(list_buf)
                if list_buf[:4] == b"INFO":
                    sub_pos = 4
                    while sub_pos + 8 <= len(list_buf) and len(info_tags) < 32:
                        sub_id = list_buf[sub_pos : sub_pos + 4].decode("latin-1", errors="replace")
                        sub_sz = struct.unpack("<I", list_buf[sub_pos + 4 : sub_pos + 8])[0]
                        avail_sub = len(list_buf) - (sub_pos + 8)
                        sub_trunc = (sub_sz > 65_536) or (sub_sz > avail_sub) or is_truncated
                        val_raw = list_buf[sub_pos + 8 : sub_pos + 8 + min(sub_sz, 65_536)]
                        red_bytes = redact_flags_in_bytes(
                            val_raw,
                            compiled_custom=compiled_custom,
                            trailing_truncated=sub_trunc,
                        )
                        for c in red_bytes.flag_candidates:
                            if c not in raw_candidates:
                                raw_candidates.append(c)
                        val_str = red_bytes.redacted_bytes.rstrip(b"\x00").decode("utf-8", errors="replace")
                        _collect(val_str)
                        safe_k = sub_id if sub_id.isalnum() and sub_id.isascii() else "INFO_TAG"
                        info_tags[safe_k] = redact_forensics_text(
                            val_str,
                            compiled_custom=compiled_custom,
                            trailing_truncated=sub_trunc,
                            max_output_chars=300,
                        )
                        step = 8 + sub_sz + (sub_sz & 1)
                        if step <= 0:
                            break
                        sub_pos += step
                else:
                    red = redact_flags_in_bytes(list_buf, compiled_custom=compiled_custom)
                    for c in red.flag_candidates:
                        if c not in raw_candidates:
                            raw_candidates.append(c)
            elif cid_bytes != b"data" and bounded_body_len > 0:
                misc_buf = fh.read(min(bounded_body_len, 65_536))
                red = redact_flags_in_bytes(misc_buf, compiled_custom=compiled_custom)
                for c in red.flag_candidates:
                    if c not in raw_candidates:
                        raw_candidates.append(c)

            pad = csize & 1
            next_pos = body_start + csize + pad
            if next_pos <= pos or is_truncated:
                break
            pos = next_pos

        trailing_bytes = 0
        if declared_riff_end < file_size:
            trailing_bytes = file_size - declared_riff_end
            fh.seek(declared_riff_end)
            tail_sample = fh.read(min(trailing_bytes, 262_144))
            tail_red = redact_flags_in_bytes(tail_sample, compiled_custom=compiled_custom)
            for c in tail_red.flag_candidates:
                if c not in raw_candidates:
                    raw_candidates.append(c)

    if fmt_info is None or data_offset is None:
        raise ValueError("Malformed WAV file: missing 'fmt ' or 'data' chunk")

    if fmt_info["format_code"] not in (1, 3):
        raise UnsupportedAudioFormatError(
            f"Unsupported WAV codec ({fmt_info['format_name']}); only uncompressed PCM and IEEE float are supported"
        )
    channels = int(fmt_info["channels"])
    sr = int(fmt_info["sample_rate_hz"])
    bits = int(fmt_info["bits_per_sample"])
    if channels < 1 or channels > MAX_AUDIO_CHANNELS:
        raise ValueError(f"Unsupported channel count ({channels}); allowed 1..{MAX_AUDIO_CHANNELS}")
    if sr < 100 or sr > 384_000:
        raise ValueError(f"Unsupported sample rate ({sr} Hz)")
    if (fmt_info["format_code"] == 1 and bits not in (8, 16, 24, 32)) or (
        fmt_info["format_code"] == 3 and bits not in (32, 64)
    ):
        raise UnsupportedAudioFormatError(f"Unsupported WAV sample bit depth ({bits}-bit)")

    bytes_per_sample = bits // 8
    frame_bytes = channels * bytes_per_sample
    total_frames = data_size // max(1, frame_bytes)
    duration_sec = round(total_frames / sr, 4) if sr > 0 else 0.0

    return (
        {
            "file_size": file_size,
            "declared_riff_end": declared_riff_end,
            "trailing_bytes": trailing_bytes,
            "fmt": fmt_info,
            "data_offset": data_offset,
            "data_size": data_size,
            "frame_bytes": frame_bytes,
            "total_frames": total_frames,
            "duration_sec": duration_sec,
            "info_tags": info_tags,
            "chunks": chunks,
        },
        raw_candidates,
    )


def _decode_wav_window(
    blob_path: Path,
    meta: dict[str, Any],
    *,
    start_sec: float,
    duration_sec: float,
) -> tuple[np.ndarray, int, int, bool]:
    """Decode a bounded [start_sec : start_sec+duration_sec] float32 array of shape (frames, channels)."""
    fmt = meta["fmt"]
    sr = int(fmt["sample_rate_hz"])
    channels = int(fmt["channels"])
    bits = int(fmt["bits_per_sample"])
    fmt_code = int(fmt["format_code"])
    frame_bytes = int(meta["frame_bytes"])
    total_frames = int(meta["total_frames"])

    start_frame = min(total_frames, max(0, int(round(start_sec * sr))))
    req_frames = max(1, int(round(min(duration_sec, MAX_DURATION_WINDOW_SEC) * sr)))
    capped_frames = min(req_frames, MAX_SAMPLES_PER_CHANNEL, max(0, total_frames - start_frame))
    window_truncated = (total_frames - start_frame) > capped_frames

    if capped_frames <= 0:
        return np.zeros((0, channels), dtype=np.float32), start_frame, 0, False

    byte_start = int(meta["data_offset"]) + (start_frame * frame_bytes)
    byte_len = capped_frames * frame_bytes
    with open(blob_path, "rb") as fh:
        fh.seek(byte_start)
        raw = fh.read(byte_len)

    actual_frames = len(raw) // frame_bytes
    raw = raw[: actual_frames * frame_bytes]
    if actual_frames == 0:
        return np.zeros((0, channels), dtype=np.float32), start_frame, 0, False

    if fmt_code == 1:
        if bits == 8:
            arr = (np.frombuffer(raw, dtype=np.uint8).astype(np.float32) - 128.0) / 128.0
        elif bits == 16:
            arr = np.frombuffer(raw, dtype="<i2").astype(np.float32) / 32768.0
        elif bits == 24:
            b = np.frombuffer(raw, dtype=np.uint8).reshape(-1, 3)
            signed = (
                b[:, 0].astype(np.int32)
                | (b[:, 1].astype(np.int32) << 8)
                | (b[:, 2].astype(np.int32) << 16)
            )
            signed = np.where(signed & 0x800000, signed - 0x1000000, signed)
            arr = signed.astype(np.float32) / 8388608.0
        else:  # 32-bit PCM
            arr = np.frombuffer(raw, dtype="<i4").astype(np.float32) / 2147483648.0
    else:
        if bits == 32:
            arr = np.frombuffer(raw, dtype="<f4").astype(np.float32)
        else:
            arr = np.frombuffer(raw, dtype="<f8").astype(np.float32)
        arr = np.nan_to_num(arr, nan=0.0, posinf=1.0, neginf=-1.0)

    return arr.reshape(actual_frames, channels), start_frame, actual_frames, window_truncated


def _compute_stft_power(samples_1d: np.ndarray, sr: int, nperseg: int) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Compute STFT power matrix via scipy.signal.spectrogram with pure-numpy fallback."""
    eff_n = min(nperseg, len(samples_1d))
    if eff_n < 16:
        raise ValueError("Audio window is too short to compute a spectrogram (minimum 16 samples)")

    if _scipy_spectrogram is not None:
        freqs, times, sxx = _scipy_spectrogram(
            samples_1d,
            fs=sr,
            window="hann",
            nperseg=eff_n,
            noverlap=eff_n // 2,
            scaling="spectrum",
            mode="psd",
        )
        return freqs, times, sxx

    # Pure-numpy fallback if scipy is ever absent
    step = max(1, eff_n // 2)
    win = np.hanning(eff_n).astype(np.float32)
    cols: list[np.ndarray] = []
    for start in range(0, len(samples_1d) - eff_n + 1, step):
        seg = samples_1d[start : start + eff_n] * win
        spec = np.abs(np.fft.rfft(seg)) ** 2
        cols.append(spec)
    sxx_np = np.column_stack(cols) if cols else np.zeros((eff_n // 2 + 1, 1), dtype=np.float32)
    freqs_np = np.fft.rfftfreq(eff_n, d=1.0 / sr)
    times_np = np.arange(sxx_np.shape[1], dtype=np.float32) * (step / sr)
    return freqs_np, times_np, sxx_np


def _extract_pcm_lsb_bytes(
    blob_path: Path,
    meta: dict[str, Any],
    *,
    channel: int,
    start_sec: float,
    bit_plane: int,
    bit_order: str,
    max_output_bytes: int,
    compiled_custom: re.Pattern[str] | None,
) -> tuple[dict[str, Any], list[str]]:
    """Extract a bounded, flag-scrubbed bitstream from integer PCM WAV sample bit planes."""
    fmt = meta["fmt"]
    fmt_code = int(fmt["format_code"])
    if fmt_code != 1:
        raise ValueError(
            "Audio LSB extraction is only supported for uncompressed integer PCM WAV streams "
            f"(8/16/24/32-bit), not {fmt['format_name']}"
        )
    if bit_plane < 0 or bit_plane > 7:
        raise ValueError("bit_plane must be between 0 and 7")
    if bit_order not in ("msb_first", "lsb_first"):
        raise ValueError(f"Unsupported bit_order '{bit_order}'")

    sr = int(fmt["sample_rate_hz"])
    channels = int(fmt["channels"])
    bits = int(fmt["bits_per_sample"])
    frame_bytes = int(meta["frame_bytes"])
    total_frames = int(meta["total_frames"])

    capped_out = max(64, min(int(max_output_bytes), MAX_AUDIO_LSB_BYTES))
    start_frame = min(total_frames, max(0, int(round(start_sec * sr))))
    avail_frames = max(0, total_frames - start_frame)
    needed_frames = capped_out * 8
    scan_frames = min(avail_frames, (capped_out + _LSB_LOOKAHEAD_BYTES) * 8)

    if scan_frames == 0:
        return (
            {
                "mode": "lsb_extract",
                "wav_meta": {
                    "channels": channels,
                    "sample_rate_hz": sr,
                    "bits_per_sample": bits,
                    "format_name": fmt["format_name"],
                    "duration_sec": meta["duration_sec"],
                },
                "channel": channel,
                "bit_plane": bit_plane,
                "bit_order": bit_order,
                "window_start_sec": round(start_frame / sr, 4) if sr > 0 else 0.0,
                "window_duration_sec": 0.0,
                "window_truncated": False,
                "extracted_bytes_count": 0,
                "truncated": False,
                "printable_ratio": 0.0,
                "redacted_spans_count": 0,
                "utf8_preview": "",
                "hex_preview": "",
                "hex_lines": [],
                "limitations": (
                    f"Extracts up to {MAX_AUDIO_LSB_BYTES} bytes from uncompressed integer PCM WAV samples; "
                    "detected flags are vaulted encrypted and overwritten with '*' before response serialization."
                ),
            },
            [],
        )

    byte_start = int(meta["data_offset"]) + (start_frame * frame_bytes)
    with open(blob_path, "rb") as fh:
        fh.seek(byte_start)
        raw = fh.read(scan_frames * frame_bytes)

    actual_frames = len(raw) // frame_bytes
    raw = raw[: actual_frames * frame_bytes]
    if actual_frames == 0:
        return (
            {
                "mode": "lsb_extract",
                "wav_meta": {
                    "channels": channels,
                    "sample_rate_hz": sr,
                    "bits_per_sample": bits,
                    "format_name": fmt["format_name"],
                    "duration_sec": meta["duration_sec"],
                },
                "channel": channel,
                "bit_plane": bit_plane,
                "bit_order": bit_order,
                "window_start_sec": round(start_frame / sr, 4) if sr > 0 else 0.0,
                "window_duration_sec": 0.0,
                "window_truncated": False,
                "extracted_bytes_count": 0,
                "truncated": False,
                "printable_ratio": 0.0,
                "redacted_spans_count": 0,
                "utf8_preview": "",
                "hex_preview": "",
                "hex_lines": [],
                "limitations": (
                    f"Extracts up to {MAX_AUDIO_LSB_BYTES} bytes from uncompressed integer PCM WAV samples; "
                    "detected flags are vaulted encrypted and overwritten with '*' before response serialization."
                ),
            },
            [],
        )

    if bits == 8:
        ch_vals = np.frombuffer(raw, dtype=np.uint8).reshape(actual_frames, channels)[:, channel]
    elif bits == 16:
        ch_vals = np.frombuffer(raw, dtype="<u2").reshape(actual_frames, channels)[:, channel]
    elif bits == 24:
        # Little-endian 24-bit PCM: bits 0..7 reside directly in byte 0 of each 3-byte sample.
        ch_vals = np.frombuffer(raw, dtype=np.uint8).reshape(actual_frames, channels, 3)[:, channel, 0]
    else:  # 32-bit integer PCM
        ch_vals = np.frombuffer(raw, dtype="<u4").reshape(actual_frames, channels)[:, channel]

    bit_arr = ((ch_vals >> bit_plane) & 1).astype(np.uint8)
    bitorder_np = "big" if bit_order == "msb_first" else "little"
    packed = np.packbits(bit_arr, bitorder=bitorder_np).tobytes()

    red = redact_flags_in_bytes(
        packed,
        compiled_custom=compiled_custom,
        trailing_truncated=(avail_frames > actual_frames),
    )
    safe_bytes = red.redacted_bytes[:capped_out]
    printable_count = sum(1 for b in safe_bytes if 32 <= b < 127 or b in (9, 10, 13))
    printable_ratio = round(printable_count / max(1, len(safe_bytes)), 4)
    utf8_preview = "".join(chr(b) if 32 <= b < 127 or b in (9, 10) else "." for b in safe_bytes[:2048])
    used_frames = min(actual_frames, needed_frames)

    return (
        {
            "mode": "lsb_extract",
            "wav_meta": {
                "channels": channels,
                "sample_rate_hz": sr,
                "bits_per_sample": bits,
                "format_name": fmt["format_name"],
                "duration_sec": meta["duration_sec"],
            },
            "channel": channel,
            "bit_plane": bit_plane,
            "bit_order": bit_order,
            "window_start_sec": round(start_frame / sr, 4) if sr > 0 else 0.0,
            "window_duration_sec": round(used_frames / sr, 4) if sr > 0 else 0.0,
            "window_truncated": avail_frames > used_frames,
            "extracted_bytes_count": len(safe_bytes),
            "truncated": avail_frames > needed_frames,
            "printable_ratio": printable_ratio,
            "redacted_spans_count": red.redacted_spans_count,
            "utf8_preview": utf8_preview,
            "hex_preview": safe_bytes[:512].hex(),
            "hex_lines": format_hex_lines(safe_bytes[:256], base_offset=0),
            "limitations": (
                f"Extracts up to {MAX_AUDIO_LSB_BYTES} bytes from uncompressed integer PCM WAV samples; "
                "detected flags are vaulted encrypted and overwritten with '*' before response serialization."
            ),
        },
        red.flag_candidates,
    )


def run_audio_forensics(
    blob_path: Path,
    *,
    mode: str = "inspect",
    channel: int = 0,
    start_sec: float = 0.0,
    duration_sec: float = 15.0,
    nperseg: int = 512,
    colormap: str = "viridis",
    bit_plane: int = 0,
    bit_order: str = "msb_first",
    max_output_bytes: int = 4096,
    flag_regex: str | None = None,
    compiled_custom: re.Pattern[str] | None = None,
) -> tuple[dict[str, Any], list[str]]:
    """Inspect RIFF/WAV metadata, extract bounded PCM LSB bits, or render an ephemeral STFT spectrogram."""
    resolved_custom = (
        compiled_custom
        if compiled_custom is not None
        else (compile_safe_flag_regex(flag_regex) if flag_regex and flag_regex.strip() else None)
    )
    meta, raw_candidates = _parse_riff_wave(blob_path, compiled_custom=resolved_custom)
    channels = int(meta["fmt"]["channels"])
    sr = int(meta["fmt"]["sample_rate_hz"])

    if channel < 0 or channel >= channels:
        raise ValueError(f"Requested channel {channel} is out of range for {channels}-channel WAV")

    if mode == "lsb_extract":
        lsb_res, lsb_cands = _extract_pcm_lsb_bytes(
            blob_path,
            meta,
            channel=channel,
            start_sec=start_sec,
            bit_plane=bit_plane,
            bit_order=bit_order,
            max_output_bytes=max_output_bytes,
            compiled_custom=resolved_custom,
        )
        merged_cands = list(raw_candidates)
        for cand in lsb_cands:
            if cand not in merged_cands:
                merged_cands.append(cand)
        return lsb_res, merged_cands

    samples, start_frame, decoded_frames, win_truncated = _decode_wav_window(
        blob_path, meta, start_sec=start_sec, duration_sec=duration_sec
    )

    if mode == "inspect":
        envelope: list[dict[str, float]] = []
        if decoded_frames > 0:
            ch_sig = samples[:, channel]
            buckets = min(256, decoded_frames)
            edges = np.linspace(0, decoded_frames, buckets + 1, dtype=int)
            for b_idx in range(buckets):
                seg = ch_sig[edges[b_idx] : max(edges[b_idx] + 1, edges[b_idx + 1])]
                rms = float(math.sqrt(float(np.mean(seg * seg)))) if seg.size else 0.0
                envelope.append(
                    {
                        "t_sec": round((start_frame + int(edges[b_idx])) / sr, 4),
                        "min": round(float(np.min(seg)), 4),
                        "max": round(float(np.max(seg)), 4),
                        "rms": round(rms, 4),
                    }
                )

        return (
            {
                "mode": "inspect",
                "wav_meta": {
                    "file_size": meta["file_size"],
                    "trailing_bytes": meta["trailing_bytes"],
                    "format_name": meta["fmt"]["format_name"],
                    "channels": channels,
                    "sample_rate_hz": sr,
                    "bits_per_sample": meta["fmt"]["bits_per_sample"],
                    "total_frames": meta["total_frames"],
                    "duration_sec": meta["duration_sec"],
                },
                "info_tags": meta["info_tags"],
                "chunks": meta["chunks"],
                "inspected_channel": channel,
                "window_start_sec": round(start_frame / sr, 4),
                "window_duration_sec": round(decoded_frames / sr, 4),
                "window_truncated": win_truncated,
                "waveform_envelope": envelope,
                "limitations": (
                    "Offline RIFF/WAVE inspector capped at 25 MiB file size and <=60s (2.88M samples/ch) "
                    "decoded window per request."
                ),
            },
            raw_candidates,
        )

    if mode == "spectrogram":
        if nperseg not in (256, 512, 1024, 2048):
            raise ValueError("nperseg must be one of 256, 512, 1024, or 2048")
        if colormap not in ("viridis", "magma", "grayscale"):
            raise ValueError("colormap must be 'viridis', 'magma', or 'grayscale'")
        if decoded_frames < 16:
            raise ValueError("Audio window contains fewer than 16 samples; cannot compute spectrogram")

        ch_sig = samples[:, channel]
        freqs, _times, sxx = _compute_stft_power(ch_sig, sr=sr, nperseg=nperseg)
        db = 10.0 * np.log10(np.maximum(sxx, 1e-12))
        # Flip vertically so high frequencies sit at the top of the image
        db_flipped = np.flipud(db)
        lo = float(np.percentile(db_flipped, 5.0))
        hi = float(np.percentile(db_flipped, 99.5))
        if hi <= lo + 1e-6:
            norm_idx = np.zeros_like(db_flipped, dtype=np.uint8)
        else:
            scaled = np.clip((db_flipped - lo) / (hi - lo), 0.0, 1.0)
            norm_idx = np.round(scaled * 255.0).astype(np.uint8)

        lut = _build_lut(colormap)
        rgb_arr = lut[norm_idx]
        spec_img = Image.fromarray(rgb_arr, mode="RGB").resize(
            (SPECTROGRAM_WIDTH, SPECTROGRAM_HEIGHT), resample=Image.Resampling.BILINEAR
        )
        out = io.BytesIO()
        spec_img.save(out, format="PNG", optimize=False)
        data_url = f"data:image/png;base64,{base64.b64encode(out.getvalue()).decode('ascii')}"

        return (
            {
                "mode": "spectrogram",
                "wav_meta": {
                    "channels": channels,
                    "sample_rate_hz": sr,
                    "bits_per_sample": meta["fmt"]["bits_per_sample"],
                    "duration_sec": meta["duration_sec"],
                },
                "channel": channel,
                "window_start_sec": round(start_frame / sr, 4),
                "window_duration_sec": round(decoded_frames / sr, 4),
                "window_truncated": win_truncated,
                "freq_min_hz": round(float(freqs[0]), 2) if freqs.size else 0.0,
                "freq_max_hz": round(float(freqs[-1]), 2) if freqs.size else round(sr / 2.0, 2),
                "nperseg": nperseg,
                "colormap": colormap,
                "preview_width": SPECTROGRAM_WIDTH,
                "preview_height": SPECTROGRAM_HEIGHT,
                "preview_data_url": data_url,
                "visual_redaction_limitation": VISUAL_REDACTION_LIMITATION,
                "limitations": (
                    "Renders an ephemeral 800x320 STFT spectrogram PNG (<=60s window, zero matplotlib/ffmpeg "
                    "dependencies, never persisted to disk)."
                ),
            },
            raw_candidates,
        )

    raise ValueError(f"Unsupported audio forensics mode: '{mode}'")
