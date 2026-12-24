"""Strict Pydantic request schemas for Phase 6b Forensics & Steganography Lab."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class StrictForensicsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ForensicsStringsRequest(StrictForensicsRequest):
    min_len: int = Field(default=4, ge=3, le=64)
    encoding: Literal["ascii", "utf16le", "utf16be", "both"] = "both"
    query: str | None = Field(default=None, max_length=128)
    offset_start: int = Field(default=0, ge=0, le=52_428_800)
    max_results: int = Field(default=200, ge=1, le=500)


class ForensicsCarveRequest(StrictForensicsRequest):
    mode: Literal["scan", "extract_slice"] = "scan"
    offset: int = Field(default=0, ge=0, le=52_428_800)
    length: int = Field(default=4096, ge=1, le=16_777_216)
    label: str = Field(default="carved_slice.bin", min_length=1, max_length=120)
    promote_to_challenge_file: bool = False


class ForensicsArchiveRequest(StrictForensicsRequest):
    mode: Literal["inspect", "extract"] = "inspect"
    selected_entries: list[str] | None = Field(default=None, max_length=32)
    selected_entry_indices: list[int] | None = Field(default=None, max_length=32)
    max_files: int = Field(default=16, ge=1, le=32)

    @field_validator("selected_entries")
    @classmethod
    def _validate_selected_entries(cls, val: list[str] | None) -> list[str] | None:
        if val is None:
            return None
        for item in val:
            if not item or len(item) > 512 or "\x00" in item:
                raise ValueError("Each selected archive entry name must be 1..512 non-null characters")
        return val

    @field_validator("selected_entry_indices")
    @classmethod
    def _validate_selected_entry_indices(cls, val: list[int] | None) -> list[int] | None:
        if val is None:
            return None
        for idx in val:
            if idx < 0 or idx >= 5_000:
                raise ValueError("Each selected archive entry index must be within 0..4999")
        return val


class ForensicsImageRequest(StrictForensicsRequest):
    mode: Literal["png_chunks", "ihdr_repair", "bit_plane", "lsb_extract", "palette", "gif_frames"]
    channel: Literal["R", "G", "B", "A", "gray"] = "R"
    channels: Literal["R", "G", "B", "RGB", "RGBA", "BGR"] = "RGB"
    bit_plane: int = Field(default=0, ge=0, le=7)
    bit_order: Literal["msb_first", "lsb_first"] = "msb_first"
    pixel_order: Literal["row_major", "column_major"] = "row_major"
    max_output_bytes: int = Field(default=4096, ge=64, le=16_384)
    max_frames: int = Field(default=16, ge=1, le=32)


class ForensicsAudioRequest(StrictForensicsRequest):
    mode: Literal["inspect", "spectrogram", "lsb_extract"] = "inspect"
    channel: int = Field(default=0, ge=0, le=7)
    start_sec: float = Field(default=0.0, ge=0.0, le=3600.0)
    duration_sec: float = Field(default=15.0, gt=0.05, le=60.0)
    nperseg: Literal[256, 512, 1024, 2048] = 512
    colormap: Literal["viridis", "magma", "grayscale"] = "viridis"
    bit_plane: int = Field(default=0, ge=0, le=7)
    bit_order: Literal["msb_first", "lsb_first"] = "msb_first"
    max_output_bytes: int = Field(default=4096, ge=64, le=16_384)


class ForensicsPcapRequest(StrictForensicsRequest):
    mode: Literal["summary", "stream"] = "summary"
    max_packets: int = Field(default=5000, ge=1, le=10_000)
    stream_index: int = Field(default=0, ge=0, le=255)
    direction: Literal["both", "client_to_server", "server_to_client"] = "both"
