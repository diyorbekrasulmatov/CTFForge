"""Security, confinement escape, and offline tool tests for Milestone 2."""

from __future__ import annotations

import shutil
import struct
import sys
import zipfile
from pathlib import Path

import pytest

from runner import executor
from runner.confinement import (
    BWRAP_BINARY,
    build_bwrap_argv,
    build_seccomp_bpf_bytes,
    has_bwrap_binary,
)
from runner.limits import ResourceLimits
from runner.registry.tools import TOOL_REGISTRY
from runner.validators import validate_and_build_command


def test_seccomp_bpf_and_bwrap_argv_structure(tmp_path: Path) -> None:
    for arch in ("x86_64", "amd64", "aarch64", "arm64"):
        bpf = build_seccomp_bpf_bytes(arch)
        assert bpf is not None
        assert len(bpf) >= 6 * 8
        assert len(bpf) % 8 == 0
    assert build_seccomp_bpf_bytes("mips64") is None

    workdir = tmp_path / "job_work"
    workdir.mkdir()
    argv = build_bwrap_argv(["/usr/bin/readelf", "-h", "--", "./target_artifact"], workdir=workdir, seccomp_fd=7)
    assert argv[0] == BWRAP_BINARY
    for flag in ("--unshare-all", "--unshare-user", "--disable-userns", "--new-session", "--die-with-parent", "--clearenv"):
        assert flag in argv
    assert "--ro-bind" in argv
    assert str(workdir) in argv
    assert "/home" not in argv
    assert "--size" in argv and "--tmpfs" in argv
    idx_sec = argv.index("--seccomp")
    assert argv[idx_sec + 1] == "7"
    assert argv[-4:] == ["--", "/usr/bin/readelf", "-h", "--", "./target_artifact"][-4:]


def test_require_confinement_fails_closed_when_unavailable(tmp_path: Path, monkeypatch) -> None:
    blob = tmp_path / "sample.elf"
    blob.write_bytes(b"\x7fELF" + b"\x00" * 60)
    workdir_base = tmp_path / "work"

    monkeypatch.setattr(
        executor,
        "probe_confinement",
        lambda *_a, **_kw: {"available": False, "engine": "none", "seccomp": False, "reason": "disabled"},
    )
    res = executor.run_tool_job(
        tool_id="readelf",
        params={"section": "headers", "wide": True},
        blob_path=blob,
        workdir_base=workdir_base,
    )
    assert res.status == "failed"
    assert res.exit_code is None
    assert res.error_message is not None
    assert "confinement" in res.error_message.lower()


def test_new_offline_tool_validators_reject_unknown_and_injection() -> None:
    for tid in ("readelf", "objdump", "pdfid", "sevenz", "steghide_info", "upx_info"):
        assert tid in TOOL_REGISTRY
        with pytest.raises(ValueError):
            validate_and_build_command(tid, {"unexpected_flag": "--evil"})
        with pytest.raises(ValueError):
            validate_and_build_command(tid, {}, target_relpath="../etc/passwd")

    with pytest.raises(ValueError):
        validate_and_build_command("readelf", {"section": "all;id"})
    with pytest.raises(ValueError):
        validate_and_build_command("objdump", {"mode": "evil"})
    with pytest.raises(ValueError):
        validate_and_build_command("steghide_info", {"quiet": True})

    # 7z strictly list-only, steghide strictly info-only, upx strictly info/test-only
    assert validate_and_build_command("sevenz", {"technical": True}).argv[1:3] == ["l", "-slt"]
    assert validate_and_build_command("steghide_info", {}).argv[1:4] == ["info", "-p", ""]
    assert "-q" not in validate_and_build_command("steghide_info", {}).argv
    assert validate_and_build_command("upx_info", {"test_integrity": False}).argv[1] == "-l"
    assert validate_and_build_command("upx_info", {"test_integrity": True}).argv[1] == "-t"


def _require_real_host_bwrap(tmp_path: Path) -> None:
    if not has_bwrap_binary():
        pytest.skip("bwrap not installed")
    probe = executor.probe_confinement(tmp_path, force_refresh=True)
    if not probe.get("available"):
        pytest.skip(f"host userns unavailable in current environment: {probe.get('reason')}")


def test_real_host_bwrap_seccomp_blocks_fs_net_userns_and_ptrace(tmp_path: Path) -> None:
    _require_real_host_bwrap(tmp_path)
    workdir = tmp_path / "escape_work"
    workdir.mkdir()
    target = workdir / "target_artifact"
    target.write_text("benign", encoding="utf-8")

    # 1. Cannot read host /home or write to read-only /work/target_artifact
    py_code = (
        "import os, pathlib, socket\n"
        "assert not pathlib.Path('/home').exists()\n"
        "try:\n"
        "  open('/work/target_artifact', 'w').write('x')\n"
        "  raise AssertionError('write succeeded')\n"
        "except OSError:\n"
        "  pass\n"
        "# Check network is unshared (only lo exists or connect fails)\n"
        "try:\n"
        "  s = socket.socket()\n"
        "  s.settimeout(0.2)\n"
        "  s.connect(('192.0.2.1', 80))\n"
        "  raise AssertionError('network succeeded')\n"
        "except OSError:\n"
        "  pass\n"
        "print('CONFINEMENT_ESCAPE_BLOCKED')\n"
    )
    system_python = "/usr/bin/python3"
    if not Path(system_python).exists():
        pytest.skip("/usr/bin/python3 not present for real-host confinement check")
    res_fs_net = executor.execute_argv(
        [system_python, "-c", py_code],
        cwd=workdir,
        limits=ResourceLimits(cpu_seconds=5, memory_mb=512, fsize_mb=4, wall_timeout_seconds=8),
        confine=True,
        require_confinement=True,
        read_only_workdir=True,
    )
    assert res_fs_net.status == "succeeded", res_fs_net.stderr
    assert "CONFINEMENT_ESCAPE_BLOCKED" in res_fs_net.stdout

    # 2. seccomp-BPF blocks ptrace and unshare with EPERM
    seccomp_code = (
        "import ctypes, errno\n"
        "libc = ctypes.CDLL(None, use_errno=True)\n"
        "rc_ptrace = libc.ptrace(0, 0, 0, 0)\n"
        "err_ptrace = ctypes.get_errno()\n"
        "rc_unshare = libc.unshare(0x10000000)\n"
        "err_unshare = ctypes.get_errno()\n"
        "assert rc_ptrace == -1 and err_ptrace == errno.EPERM, (rc_ptrace, err_ptrace)\n"
        "assert rc_unshare == -1 and err_unshare == errno.EPERM, (rc_unshare, err_unshare)\n"
        "print('SECCOMP_SYSCALLS_BLOCKED')\n"
    )
    res_sec = executor.execute_argv(
        [system_python, "-c", seccomp_code],
        cwd=workdir,
        limits=ResourceLimits(cpu_seconds=5, memory_mb=512, fsize_mb=4, wall_timeout_seconds=8),
        confine=True,
        require_confinement=True,
        read_only_workdir=True,
    )
    assert res_sec.status == "succeeded", res_sec.stderr
    assert "SECCOMP_SYSCALLS_BLOCKED" in res_sec.stdout


def test_real_host_confined_execution_of_new_offline_tools(tmp_path: Path) -> None:
    _require_real_host_bwrap(tmp_path)
    workdir_base = tmp_path / "work"

    # 1. readelf & objdump on /usr/bin/true copy
    elf_blob = tmp_path / "true.elf"
    shutil.copy2("/usr/bin/true", elf_blob)
    r_elf = executor.run_tool_job(
        tool_id="readelf",
        params={"section": "headers", "wide": True},
        blob_path=elf_blob,
        workdir_base=workdir_base,
    )
    assert r_elf.status == "succeeded", r_elf.stderr
    assert "ELF Header:" in r_elf.stdout

    r_obj = executor.run_tool_job(
        tool_id="objdump",
        params={"mode": "headers", "intel_syntax": True},
        blob_path=elf_blob,
        workdir_base=workdir_base,
    )
    assert r_obj.status == "succeeded", r_obj.stderr
    assert "file format" in r_obj.stdout.lower()

    # 2. pdfid on minimal synthetic PDF (distro-dependent package; e.g. absent in Ubuntu apt)
    if TOOL_REGISTRY["pdfid"].resolve_binary() is not None:
        pdf_blob = tmp_path / "sample.pdf"
        pdf_blob.write_bytes(
            b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n"
        )
        r_pdf = executor.run_tool_job(
            tool_id="pdfid",
            params={"all_names": False, "extra": False},
            blob_path=pdf_blob,
            workdir_base=workdir_base,
        )
        assert r_pdf.status == "succeeded", r_pdf.stderr
        assert "PDFiD" in r_pdf.stdout

    # 3. sevenz strictly list-only on synthetic ZIP
    zip_blob = tmp_path / "sample.zip"
    with zipfile.ZipFile(zip_blob, "w") as zf:
        zf.writestr("clue.txt", "benign synthetic content")
    r_7z = executor.run_tool_job(
        tool_id="sevenz",
        params={"technical": True},
        blob_path=zip_blob,
        workdir_base=workdir_base,
    )
    assert r_7z.status == "succeeded", r_7z.stderr
    assert "clue.txt" in r_7z.stdout

    # 4. steghide_info on minimal synthetic uncompressed PCM WAV
    wav_blob = tmp_path / "sample.wav"
    pcm = b"\x00\x00" * 64
    wav_header = struct.pack(
        "<4sI4s4sIHHIIHH4sI",
        b"RIFF",
        36 + len(pcm),
        b"WAVE",
        b"fmt ",
        16,
        1,
        1,
        8000,
        16000,
        2,
        16,
        b"data",
        len(pcm),
    )
    wav_blob.write_bytes(wav_header + pcm)
    r_steg = executor.run_tool_job(
        tool_id="steghide_info",
        params={},
        blob_path=wav_blob,
        workdir_base=workdir_base,
    )
    assert r_steg.status in ("succeeded", "failed")
    assert "unknown argument" not in r_steg.stderr.lower()
    assert "sample.wav" not in (r_steg.stdout + r_steg.stderr)
    assert str(tmp_path) not in (r_steg.stdout + r_steg.stderr)

    # 5. upx_info on unpacked ELF runs safely inside bwrap without unpacking or host leak
    r_upx = executor.run_tool_job(
        tool_id="upx_info",
        params={"test_integrity": False},
        blob_path=elf_blob,
        workdir_base=workdir_base,
    )
    assert r_upx.status in ("succeeded", "failed")
    assert str(tmp_path) not in (r_upx.stdout + r_upx.stderr)


def test_negative_confinement_cache_expires_after_ttl(tmp_path: Path, monkeypatch) -> None:
    executor.clear_confinement_cache()
    now = [100.0]
    monkeypatch.setattr(executor.time, "monotonic", lambda: now[0])
    calls = [0]

    def fake_has_bwrap() -> bool:
        calls[0] += 1
        return False

    monkeypatch.setattr(executor, "has_bwrap_binary", fake_has_bwrap)
    assert executor.probe_confinement(tmp_path)["available"] is False
    assert executor.probe_confinement(tmp_path)["available"] is False
    assert calls[0] == 1  # cached within negative TTL
    now[0] += executor._CONFINEMENT_NEGATIVE_TTL_SECONDS + 1.0
    assert executor.probe_confinement(tmp_path)["available"] is False
    assert calls[0] == 2  # refreshed after negative TTL expiry
    executor.clear_confinement_cache()


def test_submit_job_fails_closed_503_when_confinement_unavailable(
    admin_client, monkeypatch
) -> None:
    from app.api.v1 import jobs as jobs_api

    client, csrf = admin_client
    ch_res = client.post(
        "/api/v1/challenges",
        json={"title": "Confinement Check", "category": "reversing", "difficulty": "easy"},
        headers={"X-CSRF-Token": csrf},
    )
    assert ch_res.status_code == 201, ch_res.text
    challenge_id = ch_res.json()["id"]

    up_res = client.post(
        f"/api/v1/challenges/{challenge_id}/files",
        files={"file": ("sample.bin", b"\x7fELF" + b"\x00" * 60, "application/octet-stream")},
        headers={"X-CSRF-Token": csrf},
    )
    assert up_res.status_code == 201, up_res.text
    file_id = up_res.json()["id"]

    monkeypatch.setattr(
        jobs_api,
        "probe_confinement",
        lambda *_a, **_kw: {"available": False, "engine": "none", "seccomp": False, "reason": "disabled"},
    )
    job_res = client.post(
        f"/api/v1/challenges/{challenge_id}/jobs",
        json={"tool_id": "readelf", "file_id": file_id, "params": {"section": "headers", "wide": True}},
        headers={"X-CSRF-Token": csrf},
    )
    assert job_res.status_code == 503
    assert "confinement" in job_res.json()["error"]["message"].lower()


def test_partial_seccomp_states_fail_closed_across_probe_version_tools_submit_and_exec(
    tmp_path: Path, admin_client, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.api.v1 import jobs as jobs_api

    client, csrf = admin_client
    blob = tmp_path / "sample.elf"
    blob.write_bytes(b"\x7fELF" + b"\x00" * 60)
    workdir_base = tmp_path / "work"

    # 1. probe_confinement fails closed (available=False) when seccomp BPF cannot be built
    executor.clear_confinement_cache()
    now = [200.0]
    monkeypatch.setattr(executor.time, "monotonic", lambda: now[0])
    calls = [0]

    def _no_seccomp():
        calls[0] += 1
        return None

    monkeypatch.setattr(executor, "has_bwrap_binary", lambda: True)
    monkeypatch.setattr(executor, "build_seccomp_bpf_bytes", _no_seccomp)
    probe = executor.probe_confinement(workdir_base)
    assert probe["available"] is False
    assert probe["bwrap"] is True
    assert probe["seccomp"] is False
    assert executor.is_full_confinement_available(probe) is False

    # Partial state is cached only for the short negative TTL and refreshes afterwards
    assert executor.probe_confinement(workdir_base)["available"] is False
    assert calls[0] == 1
    now[0] += executor._CONFINEMENT_NEGATIVE_TTL_SECONDS + 1.0
    assert executor.probe_confinement(workdir_base)["available"] is False
    assert calls[0] == 2
    executor.clear_confinement_cache()

    # 2. Synthetic partial probe dict {"available": True, "seccomp": False, "engine": "bwrap"}
    #    must be rejected everywhere for require_confinement=True tools.
    partial_probe = {"available": True, "bwrap": True, "seccomp": False, "engine": "bwrap", "reason": None}
    assert executor.is_full_confinement_available(partial_probe) is False

    monkeypatch.setattr(executor, "probe_confinement", lambda *_a, **_kw: dict(partial_probe))
    monkeypatch.setattr(jobs_api, "probe_confinement", lambda *_a, **_kw: dict(partial_probe))

    res = executor.run_tool_job(
        tool_id="readelf",
        params={"section": "headers", "wide": True},
        blob_path=blob,
        workdir_base=workdir_base,
    )
    assert res.status == "failed"
    assert res.exit_code is None
    assert res.error_message is not None and "bwrap+seccomp" in res.error_message

    # Version probes propagate confine=True & require_confinement and never mark confined tools available
    seen_probe_calls: list[tuple[bool, bool]] = []
    orig_exec = executor.execute_argv

    def _spy_exec(argv, **kwargs):
        seen_probe_calls.append((bool(kwargs.get("confine")), bool(kwargs.get("require_confinement"))))
        return orig_exec(argv, **kwargs)

    from runner.registry.tools import TOOL_REGISTRY, ToolSpec

    monkeypatch.setattr(executor, "execute_argv", _spy_exec)
    readelf_spec = TOOL_REGISTRY["readelf"]
    monkeypatch.setattr(ToolSpec, "resolve_binary", lambda self: f"/usr/bin/{self.tool_id}")
    ver_res = executor.probe_tool_version(readelf_spec, workdir_base)
    assert ver_res["available"] is False
    assert ver_res["version"] is None
    assert seen_probe_calls == [(True, True)]

    # Non-zero exit from version probe (e.g., bwrap failure despite positive cache) also fails closed
    monkeypatch.setattr(
        executor,
        "probe_confinement",
        lambda *_a, **_kw: {"available": True, "bwrap": True, "seccomp": True, "engine": "bwrap+seccomp", "reason": None},
    )
    monkeypatch.setattr(
        executor,
        "execute_argv",
        lambda *_a, **_kw: executor.ExecutionResult("failed", 1, "", "bwrap: seccomp error", False, "Process exited with code 1"),
    )
    ver_fail = executor.probe_tool_version(readelf_spec, workdir_base)
    assert ver_fail["available"] is False
    assert ver_fail["version"] is None

    monkeypatch.setattr(executor, "probe_confinement", lambda *_a, **_kw: dict(partial_probe))

    tools_resp = client.get("/api/v1/tools")
    assert tools_resp.status_code == 200
    items_by_id = {item["tool_id"]: item for item in tools_resp.json()["items"]}
    for confined_id in ("readelf", "objdump", "pdfid", "sevenz", "steghide_info", "upx_info"):
        assert items_by_id[confined_id]["confinement_active"] is False
        assert items_by_id[confined_id]["available"] is False

    ch_res = client.post(
        "/api/v1/challenges",
        json={"title": "Partial Seccomp Reject", "category": "reversing", "difficulty": "easy"},
        headers={"X-CSRF-Token": csrf},
    )
    assert ch_res.status_code == 201
    ch_id = ch_res.json()["id"]
    up_res = client.post(
        f"/api/v1/challenges/{ch_id}/files",
        files={"file": ("sample.bin", b"\x7fELF" + b"\x00" * 60, "application/octet-stream")},
        headers={"X-CSRF-Token": csrf},
    )
    assert up_res.status_code == 201
    file_id = up_res.json()["id"]
    job_res = client.post(
        f"/api/v1/challenges/{ch_id}/jobs",
        json={"tool_id": "readelf", "file_id": file_id, "params": {"section": "headers", "wide": True}},
        headers={"X-CSRF-Token": csrf},
    )
    assert job_res.status_code == 503


def test_real_host_version_probes_run_under_full_confinement(tmp_path: Path) -> None:
    executor.clear_confinement_cache()
    _require_real_host_bwrap(tmp_path)
    readelf_spec = TOOL_REGISTRY["readelf"]
    probe = executor.probe_confinement(tmp_path, force_refresh=True)
    assert executor.is_full_confinement_available(probe) is True
    ver = executor.probe_tool_version(readelf_spec, tmp_path)
    assert ver["available"] is True
    assert isinstance(ver["version"], str) and ver["version"]
