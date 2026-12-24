"""Tools must fail closed without a sandbox, and seccomp must reject x32 calls."""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from runner import executor
from runner.confinement import build_seccomp_bpf_bytes


@pytest.mark.parametrize("allow_unconfined", [False, True])
def test_unsandboxed_tools_require_opt_in(tmp_path: Path, monkeypatch, allow_unconfined: bool) -> None:
    monkeypatch.setattr(executor, "probe_confinement", lambda *_a, **_k: {"available": False})
    monkeypatch.setattr(executor, "_ALLOW_UNCONFINED", allow_unconfined)
    blob = tmp_path / "blob"
    blob.write_bytes(b"hello\n")

    result = executor.run_tool_job(tool_id="file", params={}, blob_path=blob, workdir_base=tmp_path / "work")

    assert result.status == ("succeeded" if allow_unconfined else "failed")


def _evaluate(program: bytes, arch: int, number: int) -> int:
    insns = [struct.unpack_from("<HBBI", program, i) for i in range(0, len(program), 8)]
    data = {0: number, 4: arch}
    pc = acc = 0
    while True:
        code, jt, jf, k = insns[pc]
        pc += 1
        if code == 0x20:
            acc = data[k]
        elif code == 0x15:
            pc += jt if acc == k else jf
        elif code == 0x35:
            pc += jt if acc >= k else jf
        else:
            assert code == 0x06
            return k


def test_seccomp_denies_x32_and_allows_ordinary_calls() -> None:
    program = build_seccomp_bpf_bytes("x86_64")
    assert program is not None
    deny, allow = 0x00050001, 0x7FFF0000
    assert _evaluate(program, 0xC000003E, 0) == allow  # read
    assert _evaluate(program, 0xC000003E, 101) == deny  # ptrace
    assert _evaluate(program, 0xC000003E, 0x40000000 | 521) == deny  # x32 ptrace
