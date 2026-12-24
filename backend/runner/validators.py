"""Strict typed argument validators and command builders for allowlisted tools."""

from __future__ import annotations

import shlex
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from runner.registry.tools import (
    TOOL_REGISTRY,
    BinwalkParams,
    ExiftoolParams,
    FileParams,
    ObjdumpParams,
    PdfidParams,
    ReadelfParams,
    SevenzParams,
    SteghideInfoParams,
    StringsParams,
    ToolSpec,
    TsharkParams,
    UpxInfoParams,
)

# Adding registry metadata alone must never enable a new tool or argument builder.
_OFFLINE_MODELS = {
    "file": FileParams,
    "strings": StringsParams,
    "exiftool": ExiftoolParams,
    "binwalk": BinwalkParams,
    "tshark": TsharkParams,
    "readelf": ReadelfParams,
    "objdump": ObjdumpParams,
    "pdfid": PdfidParams,
    "sevenz": SevenzParams,
    "steghide_info": SteghideInfoParams,
    "upx_info": UpxInfoParams,
}


def get_offline_tool(tool_id: str) -> ToolSpec | None:
    """Return only reviewed file-based tools with their matching typed builders."""
    spec = TOOL_REGISTRY.get(tool_id)
    if (
        not isinstance(spec, ToolSpec)
        or spec.tool_id != tool_id
        or spec.worker_profile != "offline"
        or not spec.requires_file
        or tool_id not in _OFFLINE_MODELS
        or spec.param_model is not _OFFLINE_MODELS[tool_id]
    ):
        return None
    return spec


def offline_tools() -> list[ToolSpec]:
    """Use the submission policy for every availability and registry view."""
    return [spec for key in _OFFLINE_MODELS if (spec := get_offline_tool(key)) is not None]


@dataclass(frozen=True)
class ValidatedCommand:
    spec: ToolSpec
    binary_path: str
    argv: list[str]
    equivalent_cli: str
    normalized_params: dict[str, Any]


def validate_and_build_command(
    tool_id: str,
    params: dict[str, Any] | None = None,
    *,
    target_relpath: str = "./target_artifact",
) -> ValidatedCommand:
    """Validate tool ID and typed parameters, producing a safe shell=False argv list."""
    spec = get_offline_tool(tool_id)
    if spec is None:
        raise ValueError("Only approved offline tools are available")

    if not target_relpath.startswith("./") or ".." in target_relpath or target_relpath.startswith("-"):
        raise ValueError("Invalid target artifact relative path")

    try:
        model = spec.param_model.model_validate(params or {})
    except ValidationError as exc:
        raise ValueError(f"Invalid parameters for '{tool_id}': {exc}") from exc

    binary_path = spec.resolve_binary()
    if binary_path is None:
        raise FileNotFoundError(f"Tool binary unavailable for '{tool_id}'")

    argv: list[str] = [binary_path]

    if isinstance(model, FileParams):
        if model.brief:
            argv.append("-b")
        if model.mime:
            argv.append("--mime")
        argv.extend(["--", target_relpath])
    elif isinstance(model, StringsParams):
        argv.extend(["-n", str(model.min_len), "-e", model.encoding])
        if model.offset_radix != "none":
            argv.extend(["-t", model.offset_radix])
        argv.extend(["--", target_relpath])
    elif isinstance(model, ExiftoolParams):
        if model.json_output:
            argv.append("-j")
        else:
            argv.extend(["-G", "-a", "-s"])
        if model.numeric:
            argv.append("-n")
        argv.extend(["--", target_relpath])
    elif isinstance(model, BinwalkParams):
        if Path(binary_path).name == "binwalk3":
            argv.extend(["-t", "1"])
            if model.search_all:
                argv.append("-a")
        else:
            if model.search_all:
                argv.append("-I")
        if model.verbose:
            argv.append("-v")
        argv.append(target_relpath)
    elif isinstance(model, TsharkParams):
        argv.extend(
            [
                "-n",
                "-o",
                "nameres.network_name:FALSE",
                "-r",
                target_relpath,
                "-c",
                str(model.max_packets),
            ]
        )
        if model.mode == "protocols":
            argv.extend(["-q", "-z", "io,phs"])
        elif model.mode == "conversations":
            argv.extend(["-q", "-z", "conv,ip", "-z", "conv,tcp", "-z", "conv,udp"])
        elif model.mode == "dns":
            argv.extend(
                [
                    "-Y",
                    "dns",
                    "-T",
                    "fields",
                    "-e",
                    "frame.number",
                    "-e",
                    "ip.src",
                    "-e",
                    "ip.dst",
                    "-e",
                    "dns.qry.name",
                    "-e",
                    "dns.a",
                    "-e",
                    "dns.txt",
                ]
            )
        elif model.mode == "http":
            argv.extend(
                [
                    "-Y",
                    "http",
                    "-T",
                    "fields",
                    "-e",
                    "frame.number",
                    "-e",
                    "ip.src",
                    "-e",
                    "ip.dst",
                    "-e",
                    "http.request.method",
                    "-e",
                    "http.host",
                    "-e",
                    "http.request.uri",
                    "-e",
                    "http.response.code",
                ]
            )
        elif model.mode == "tls":
            argv.extend(
                [
                    "-Y",
                    "tls.handshake",
                    "-T",
                    "fields",
                    "-e",
                    "frame.number",
                    "-e",
                    "ip.src",
                    "-e",
                    "ip.dst",
                    "-e",
                    "tls.handshake.extensions_server_name",
                ]
            )
    elif isinstance(model, ReadelfParams):
        flag_map = {
            "headers": "-h",
            "sections": "-S",
            "symbols": "-s",
            "dynamic": "-d",
            "relocs": "-r",
            "notes": "-n",
        }
        argv.append(flag_map[model.section])
        if model.wide:
            argv.append("-W")
        argv.extend(["--", target_relpath])
    elif isinstance(model, ObjdumpParams):
        mode_flags = {
            "headers": ["-f", "-p"],
            "sections": ["-h"],
            "symbols": ["-t"],
            "disassemble": ["-d"],
        }
        argv.extend(mode_flags[model.mode])
        if model.mode == "disassemble" and model.intel_syntax:
            argv.extend(["-M", "intel"])
        argv.extend(["--", target_relpath])
    elif isinstance(model, PdfidParams):
        if model.all_names:
            argv.append("-a")
        if model.extra:
            argv.append("-e")
        argv.extend(["--", target_relpath])
    elif isinstance(model, SevenzParams):
        argv.append("l")
        if model.technical:
            argv.append("-slt")
        argv.extend(["-ba", "--", target_relpath])
    elif isinstance(model, SteghideInfoParams):
        argv.extend(["info", "-p", "", target_relpath])
    elif isinstance(model, UpxInfoParams):
        argv.append("-t" if model.test_integrity else "-l")
        argv.extend(["--", target_relpath])
    else:
        raise ValueError(f"No argument builder defined for '{tool_id}'")

    normalized = model.model_dump()
    return ValidatedCommand(
        spec=spec,
        binary_path=binary_path,
        argv=argv,
        equivalent_cli=shlex.join(argv),
        normalized_params=normalized,
    )
