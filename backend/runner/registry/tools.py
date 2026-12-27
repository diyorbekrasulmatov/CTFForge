"""Allowlisted offline tool registry with strict Pydantic parameter schemas."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from runner.limits import ResourceLimits


class StrictToolParams(BaseModel):
    model_config = ConfigDict(extra="forbid")


class FileParams(StrictToolParams):
    brief: bool = False
    mime: bool = False


class StringsParams(StrictToolParams):
    min_len: int = Field(default=4, ge=3, le=64)
    encoding: Literal["s", "S", "l", "b", "L", "B"] = "s"
    offset_radix: Literal["none", "x", "d", "o"] = "x"


class ExiftoolParams(StrictToolParams):
    json_output: bool = False
    numeric: bool = False


class BinwalkParams(StrictToolParams):
    search_all: bool = False
    verbose: bool = False


class TsharkParams(StrictToolParams):
    mode: Literal["summary", "protocols", "conversations", "dns", "http", "tls"] = "summary"
    max_packets: int = Field(default=500, ge=1, le=5000)


class ReadelfParams(StrictToolParams):
    section: Literal["headers", "sections", "symbols", "dynamic", "relocs", "notes"] = "headers"
    wide: bool = True


class ObjdumpParams(StrictToolParams):
    mode: Literal["headers", "sections", "symbols", "disassemble"] = "headers"
    intel_syntax: bool = True


class PdfidParams(StrictToolParams):
    all_names: bool = False
    extra: bool = False


class SevenzParams(StrictToolParams):
    technical: bool = True


class SteghideInfoParams(StrictToolParams):
    pass


class UpxInfoParams(StrictToolParams):
    test_integrity: bool = False


@dataclass(frozen=True)
class ToolSpec:
    tool_id: str
    display_name: str
    description: str
    binary_candidates: tuple[str, ...]
    version_args: tuple[str, ...]
    worker_profile: Literal["offline", "net"]
    param_model: type[StrictToolParams]
    limits: ResourceLimits = ResourceLimits()
    requires_file: bool = True
    require_confinement: bool = False
    read_only_workdir: bool = True
    # Debian/Ubuntu package that provides the binary; shown to users when it is missing.
    package_hint: str | None = None

    def resolve_binary(self) -> str | None:
        for candidate in self.binary_candidates:
            p = Path(candidate)
            if p.is_file() and p.stat().st_mode & 0o111:
                return str(p)
        return None


TOOL_REGISTRY: dict[str, ToolSpec] = {
    "file": ToolSpec(
        tool_id="file",
        package_hint="file",
        display_name="file (libmagic)",
        description="Identify file type and magic signatures.",
        binary_candidates=("/usr/bin/file", "/bin/file"),
        version_args=("--version",),
        worker_profile="offline",
        param_model=FileParams,
    ),
    "strings": ToolSpec(
        tool_id="strings",
        package_hint="binutils",
        display_name="GNU strings",
        description="Extract printable ASCII/UTF-16 strings with offsets.",
        binary_candidates=("/usr/bin/strings",),
        version_args=("--version",),
        worker_profile="offline",
        param_model=StringsParams,
    ),
    "exiftool": ToolSpec(
        tool_id="exiftool",
        package_hint="libimage-exiftool-perl",
        display_name="ExifTool",
        description="Extract embedded image, document, and media metadata.",
        binary_candidates=("/usr/bin/exiftool",),
        version_args=("-ver",),
        worker_profile="offline",
        param_model=ExiftoolParams,
    ),
    "binwalk": ToolSpec(
        tool_id="binwalk",
        package_hint="binwalk",
        display_name="Binwalk",
        description="Scan binaries for embedded file signatures and offsets (read-only scan).",
        binary_candidates=("/usr/bin/binwalk3", "/usr/bin/binwalk"),
        version_args=("--version",),
        worker_profile="offline",
        param_model=BinwalkParams,
    ),
    "tshark": ToolSpec(
        tool_id="tshark",
        package_hint="tshark",
        display_name="TShark (Wireshark CLI)",
        description="Offline packet capture protocol, conversation, and header inspection (no live capture or name resolution).",
        binary_candidates=("/usr/bin/tshark",),
        version_args=("-v",),
        worker_profile="offline",
        param_model=TsharkParams,
        limits=ResourceLimits(
            cpu_seconds=10,
            memory_mb=1536,
            fsize_mb=8,
            wall_timeout_seconds=15,
            max_output_bytes=262_144,
        ),
    ),
    "readelf": ToolSpec(
        tool_id="readelf",
        package_hint="binutils",
        display_name="GNU readelf",
        description="Static ELF header, section, symbol, dynamic, and relocation inspection (bwrap+seccomp).",
        binary_candidates=("/usr/bin/readelf",),
        version_args=("--version",),
        worker_profile="offline",
        param_model=ReadelfParams,
        require_confinement=True,
        limits=ResourceLimits(
            cpu_seconds=10,
            memory_mb=1024,
            fsize_mb=8,
            wall_timeout_seconds=15,
            max_output_bytes=262_144,
        ),
    ),
    "objdump": ToolSpec(
        tool_id="objdump",
        package_hint="binutils",
        display_name="GNU objdump",
        description="Static ELF/PE section headers, symbols, and disassembly inspection (bwrap+seccomp).",
        binary_candidates=("/usr/bin/objdump",),
        version_args=("--version",),
        worker_profile="offline",
        param_model=ObjdumpParams,
        require_confinement=True,
        limits=ResourceLimits(
            cpu_seconds=10,
            memory_mb=1024,
            fsize_mb=8,
            wall_timeout_seconds=15,
            max_output_bytes=262_144,
        ),
    ),
    "pdfid": ToolSpec(
        tool_id="pdfid",
        package_hint="pdfid",
        display_name="PDFiD",
        description="Inspect PDF object keywords and suspicious triggers without rendering (bwrap+seccomp).",
        binary_candidates=("/usr/bin/pdfid",),
        version_args=("--version",),
        worker_profile="offline",
        param_model=PdfidParams,
        require_confinement=True,
        limits=ResourceLimits(
            cpu_seconds=10,
            memory_mb=1024,
            fsize_mb=8,
            wall_timeout_seconds=15,
            max_output_bytes=262_144,
        ),
    ),
    "sevenz": ToolSpec(
        tool_id="sevenz",
        package_hint="p7zip-full",
        display_name="7-Zip (List-Only)",
        description="Inspect archive contents and compression metadata strictly list-only (bwrap+seccomp).",
        binary_candidates=("/usr/bin/7z",),
        version_args=("-h",),
        worker_profile="offline",
        param_model=SevenzParams,
        require_confinement=True,
        limits=ResourceLimits(
            cpu_seconds=10,
            memory_mb=1536,
            fsize_mb=8,
            wall_timeout_seconds=15,
            max_output_bytes=262_144,
        ),
    ),
    "steghide_info": ToolSpec(
        tool_id="steghide_info",
        package_hint="steghide",
        display_name="Steghide Info",
        description="Inspect cover/stego image and audio headers read-only without extracting (bwrap+seccomp).",
        binary_candidates=("/usr/bin/steghide",),
        version_args=("--version",),
        worker_profile="offline",
        param_model=SteghideInfoParams,
        require_confinement=True,
        limits=ResourceLimits(
            cpu_seconds=10,
            memory_mb=1024,
            fsize_mb=8,
            wall_timeout_seconds=15,
            max_output_bytes=262_144,
        ),
    ),
    "upx_info": ToolSpec(
        tool_id="upx_info",
        package_hint="upx-ucl",
        display_name="UPX (Info/Integrity)",
        description="Inspect UPX packer headers and integrity read-only without unpacking or executing (bwrap+seccomp).",
        binary_candidates=("/usr/bin/upx",),
        version_args=("--version",),
        worker_profile="offline",
        param_model=UpxInfoParams,
        require_confinement=True,
        limits=ResourceLimits(
            cpu_seconds=10,
            memory_mb=1024,
            fsize_mb=8,
            wall_timeout_seconds=15,
            max_output_bytes=262_144,
        ),
    ),
}
