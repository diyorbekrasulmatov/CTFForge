"""Decoded-preview checks for synthetic, digitally embedded image markers."""

import base64
import io
from pathlib import Path

import numpy as np
import pytest
from PIL import Image

from engines.forensics import image_stego as stego


def _marker() -> bytes:
    return b"CTF" + bytes((123,)) + b"preview_check" + bytes((125,))


def _pixels(channel: str, plane: int, order: str, transpose: bool) -> np.ndarray:
    arr = np.zeros((24, 32, 4), dtype=np.uint8)
    flat = arr.reshape(-1, 4)
    bits = np.unpackbits(np.frombuffer(_marker(), dtype=np.uint8), bitorder=order)
    if channel == "gray":
        # Mean is odd, even though each original channel is even.
        flat[:len(bits), :2] = (bits * 2)[:, None]
    else:
        indices = ["RGBA".index(ch) for ch in channel]
        cells = np.arange(len(bits))
        flat[cells // len(indices), np.take(indices, cells % len(indices))] = bits << plane
    return arr.transpose(1, 0, 2) if transpose else arr


def _decode(report: dict) -> np.ndarray:
    encoded = report["preview_data_url"].split(",", 1)[1]
    with Image.open(io.BytesIO(base64.b64decode(encoded))) as img:
        return np.asarray(img)


@pytest.mark.parametrize("plane", range(8))
@pytest.mark.parametrize("order,transpose", [("big", True), ("little", False), ("little", True)])
def test_all_bit_planes_and_traversals(tmp_path: Path, plane: int, order: str, transpose: bool) -> None:
    channel = "RGBA"[plane % 4]
    p = tmp_path / "plane.png"
    Image.fromarray(_pixels(channel, plane, order, transpose)).save(p)
    report, candidates = stego.run_image_forensics(p, mode="bit_plane", channel=channel, bit_plane=plane)
    assert report["digital_lsb_flags_scrubbed"] > 0
    assert bool(_marker().decode() in candidates)
    assert not _decode(report).any()


@pytest.mark.parametrize("channel", ("R", "A", "RGB", "RGBA", "BGR", "BGRA", "gray"))
def test_ihdr_repaired_color_preview(tmp_path: Path, channel: str) -> None:
    p = tmp_path / "repaired.png"
    Image.fromarray(_pixels(channel, 0 if channel == "gray" else 5, "little", True)).save(p)
    raw = bytearray(p.read_bytes())
    raw[16:20] = (1).to_bytes(4, "big")
    p.write_bytes(raw)
    result, candidates = stego.run_image_forensics(p, mode="ihdr_repair")
    assert result["repair_succeeded"]
    assert bool(_marker().decode() in candidates)
    assert not _decode(result).any()


@pytest.mark.parametrize("kind", ("GIF", "PNG"))
def test_indexed_preview_and_resampling(tmp_path: Path, kind: str) -> None:
    dim = 256 if kind == "GIF" else 512
    p = tmp_path / ("indexed." + kind.lower())
    indices = np.zeros((dim, dim), dtype=np.uint8)
    bits = np.unpackbits(np.frombuffer(_marker(), dtype=np.uint8), bitorder="little")
    indices.flat[:len(bits)] = bits
    # Only the sampled pixels carry a contiguous packed marker.
    full = np.zeros((dim * 2, dim * 2), dtype=np.uint8)
    full[1::2, 1::2] = indices
    img = Image.fromarray(full)
    img.putpalette(bytes((0, 0, 0, 2, 0, 0)) + bytes(762))
    img.save(p, optimize=False)
    mode = "gif_frames" if kind == "GIF" else "bit_plane"
    result, candidates = stego.run_image_forensics(p, mode=mode, bit_plane=1)
    if kind == "GIF":
        result = result["frames"][0]
    assert bool(_marker().decode() in candidates)
    assert not _decode(result).any()


def test_gif_palette_and_safe_frame(tmp_path: Path) -> None:
    p = tmp_path / "palette.gif"
    img = Image.new("P", (24, 32))
    img.putpalette(_marker().ljust(768, bytes(1)))
    img.save(p, optimize=False)
    result, candidates = stego.run_image_forensics(p, mode="gif_frames")
    assert bool(_marker().decode() in candidates)
    assert not _decode(result["frames"][0]).any()

    Image.new("RGB", (24, 32), (43, 78, 102)).save(p)
    safe, _ = stego.run_image_forensics(p, mode="gif_frames")
    assert tuple(_decode(safe["frames"][0])[0, 0]) == (43, 78, 102, 255)


@pytest.mark.parametrize("mode", ("bit_plane", "ihdr_repair", "gif_frames"))
def test_preview_scan_deadline_fails_closed(
    tmp_path: Path, mode: str, monkeypatch: pytest.MonkeyPatch,
) -> None:
    p = tmp_path / ("safe.gif" if mode == "gif_frames" else "safe.png")
    Image.new("RGB", (25, 28), (91, 127, 16)).save(p)
    # Freeze the clock until the first stream is examined, then expire it.
    class Clock:
        now = 0.0

        @classmethod
        def monotonic(cls) -> float:
            return cls.now

    original = stego._PreviewGuard.scan

    def expire(guard: stego._PreviewGuard, data: bytes) -> int:
        Clock.now += 2.0
        return original(guard, data)

    monkeypatch.setattr(stego, "time", Clock)
    monkeypatch.setattr(stego._PreviewGuard, "scan", expire)
    result, _ = stego.run_image_forensics(p, mode=mode)
    assert result["budget_exhausted"]
    assert not _decode(result["frames"][0] if mode == "gif_frames" else result).any()


def test_gray_image_custom_rule_and_clean_downscaled_ratio(tmp_path: Path) -> None:
    p = tmp_path / "gray.png"
    data = np.zeros((32, 32), dtype=np.uint8)
    marker = "CODE_" + "123456"
    bits = np.unpackbits(np.frombuffer(marker.encode(), dtype=np.uint8), bitorder="little")
    data.flat[:len(bits)] = bits << 3
    Image.fromarray(data.T).save(p)
    result, candidates = stego.run_image_forensics(
        p, mode="bit_plane", channel="gray", bit_plane=3, flag_regex=r"CODE_[0-9]{6}"
    )
    assert bool(marker in candidates)
    assert not _decode(result).any()

    original = np.zeros((4, 1024), dtype=np.uint8)
    original[:, 1::2] = 1
    Image.fromarray(original).save(p)
    result, _ = stego.run_image_forensics(p, mode="bit_plane", channel="R")
    assert result["ones_ratio"] == 0.5
    assert _decode(result).shape == (2, 512)
    assert _decode(result).all()
