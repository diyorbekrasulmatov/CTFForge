"""Security tests for Phase 3: AST subprocess isolation, injection rejection, limits, timeout."""

from __future__ import annotations

import ast
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from runner.executor import execute_argv
from runner.limits import ResourceLimits
from runner.validators import validate_and_build_command


def test_only_executor_imports_subprocess() -> None:
    backend_root = Path(__file__).resolve().parents[2]
    allowed = Path("runner/executor.py")
    violations: list[str] = []

    for py_file in backend_root.rglob("*.py"):
        if ".venv" in py_file.parts or "__pycache__" in py_file.parts:
            continue
        rel = py_file.relative_to(backend_root)
        if rel == Path("scripts/lint_and_typecheck.py"):
            continue
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(rel))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import) and any(a.name == "subprocess" for a in node.names):
                if rel != allowed:
                    violations.append(f"{rel}:{node.lineno}")
            if isinstance(node, ast.ImportFrom) and node.module == "subprocess":
                if rel != allowed:
                    violations.append(f"{rel}:{node.lineno}")

    assert violations == [], f"Unauthorized subprocess usage: {violations}"


def test_disallowed_tools_and_option_injection_rejected(
    member_client: tuple[TestClient, str],
) -> None:
    cli, csrf = member_client
    ch_id = cli.post(
        "/api/v1/challenges",
        json={"title": "SecJob", "category": "misc"},
        headers={"X-CSRF-Token": csrf},
    ).json()["id"]
    file_id = cli.post(
        f"/api/v1/challenges/{ch_id}/files",
        files={"file": ("--help;id", b"hello world", "text/plain")},
        headers={"X-CSRF-Token": csrf},
    ).json()["id"]

    # Disallowed tool
    bad_tool = cli.post(
        f"/api/v1/challenges/{ch_id}/jobs",
        json={"tool_id": "bash", "file_id": file_id, "params": {}},
        headers={"X-CSRF-Token": csrf},
    )
    assert bad_tool.status_code == 400

    # Extra free-form parameter injection
    bad_param = cli.post(
        f"/api/v1/challenges/{ch_id}/jobs",
        json={"tool_id": "strings", "file_id": file_id, "params": {"extra": "--all; cat /etc/passwd"}},
        headers={"X-CSRF-Token": csrf},
    )
    assert bad_param.status_code == 400

    # Invalid parameter type/range
    bad_min = cli.post(
        f"/api/v1/challenges/{ch_id}/jobs",
        json={"tool_id": "strings", "file_id": file_id, "params": {"min_len": 1}},
        headers={"X-CSRF-Token": csrf},
    )
    assert bad_min.status_code == 400

    # Validator rejects suspicious relative target path
    with pytest.raises(ValueError):
        validate_and_build_command("file", {}, target_relpath="-evil")


def test_executor_timeout_process_group_kill_and_output_cap(tmp_path: Path) -> None:
    # Timeout + process-group kill
    t0 = time.monotonic()
    res_timeout = execute_argv(
        ["/bin/sh", "-c", "sleep 20 & wait"],
        cwd=tmp_path,
        limits=ResourceLimits(wall_timeout_seconds=1, cpu_seconds=5, memory_mb=512, fsize_mb=8),
    )
    elapsed = time.monotonic() - t0
    assert res_timeout.status == "timed_out"
    assert elapsed < 4.0

    # Cancellation check kills process group promptly
    flag = {"cancel": False}
    t_start = time.monotonic()

    def _cancel_after() -> bool:
        if time.monotonic() - t_start > 0.2:
            flag["cancel"] = True
        return flag["cancel"]

    res_cancel = execute_argv(
        ["/bin/sh", "-c", "sleep 20"],
        cwd=tmp_path,
        limits=ResourceLimits(wall_timeout_seconds=10, cpu_seconds=5, memory_mb=512, fsize_mb=8),
        cancel_check=_cancel_after,
    )
    assert res_cancel.status == "cancelled"

    # Output cap truncation
    res_cap = execute_argv(
        ["/usr/bin/python3", "-c", "print('A' * 4096)"],
        cwd=tmp_path,
        limits=ResourceLimits(wall_timeout_seconds=5, cpu_seconds=5, memory_mb=512, fsize_mb=8, max_output_bytes=256),
    )
    assert res_cap.status == "succeeded"
    assert res_cap.is_truncated is True
    assert len(res_cap.stdout.encode("utf-8")) <= 256
