"""First-run experience: setup, launcher and preflight failures must say what to do next."""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import sys
from pathlib import Path

import pytest

from app import cli
from app.config import Settings
from runner import executor
from runner.executor import ExecutionResult, execute_argv
from runner.limits import ResourceLimits

ROOT = Path(__file__).resolve().parents[3]
LIMITS = ResourceLimits(cpu_seconds=20, memory_mb=1536, fsize_mb=32, wall_timeout_seconds=30)
PORT = "18097"


@pytest.fixture()
def checkout(tmp_path: Path) -> Path:
    """A disposable checkout that reuses this repository's code but has its own data and secrets."""
    root = tmp_path / "checkout"
    (root / "backend" / ".venv" / "bin").mkdir(parents=True)
    for name in ("app", "engines", "migrations", "runner", "alembic.ini"):
        (root / "backend" / name).symlink_to(ROOT / "backend" / name)
    (root / "scripts").symlink_to(ROOT / "scripts", target_is_directory=True)
    python = root / "backend" / ".venv" / "bin" / "python"
    python.write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n', encoding="utf-8")
    python.chmod(0o755)
    return root


def _launch(checkout: Path, *args: str, cwd: Path | None = None) -> ExecutionResult:
    script = checkout / "scripts" / "start-dev.sh"
    return execute_argv(["/bin/bash", str(script), "--port", PORT, *args], cwd=cwd or checkout, limits=LIMITS)


def _create_db(path: Path, revision: str) -> None:
    from alembic import command
    from alembic.config import Config

    path.parent.mkdir(parents=True, exist_ok=True)
    config = Config()
    config.set_main_option("script_location", str(ROOT / "backend" / "migrations"))
    config.set_main_option("sqlalchemy.url", f"sqlite:///{path}")
    command.upgrade(config, revision)


def test_launcher_without_install_or_database_names_the_next_command(checkout: Path) -> None:
    res = _launch(checkout, "--auth")
    assert res.exit_code == 1
    assert "make db-init" in res.stderr and "make admin" in res.stderr
    assert "DATA_DIR" not in res.stderr

    (checkout / "backend" / ".venv" / "bin" / "python").unlink()
    res = _launch(checkout, "--auth")
    assert res.exit_code == 1 and "make setup" in res.stderr


def test_relative_data_dir_from_another_folder_gets_absolute_commands(checkout: Path, tmp_path: Path) -> None:
    elsewhere = tmp_path / "else where"
    elsewhere.mkdir()
    res = _launch(checkout, "--auth", "--data-dir", "my data", cwd=elsewhere)
    assert res.exit_code == 1
    expected = str(elsewhere / "my data").replace(" ", "\\ ")
    assert f"make db-init DATA_DIR={expected}" in res.stderr
    assert f"make admin DATA_DIR={expected}" in res.stderr
    assert not (checkout / "my data").exists()


def test_launcher_refuses_outdated_database_without_changing_it(checkout: Path, tmp_path: Path) -> None:
    data = tmp_path / "old"
    _create_db(data / "ctfforge.db", "0008_assistant")
    before = (data / "ctfforge.db").read_bytes()
    res = _launch(checkout, "--auth", "--data-dir", str(data))
    assert res.exit_code == 1
    assert "needs an upgrade" in res.stderr
    assert f"./scripts/backup.sh --output-dir {data}/backups --db-path {data}/ctfforge.db" in res.stderr
    assert f"make db-init DATA_DIR={data}" in res.stderr
    assert (data / "ctfforge.db").read_bytes() == before


def test_launcher_identifies_a_database_from_a_newer_version(checkout: Path, tmp_path: Path) -> None:
    data = tmp_path / "newer"
    _create_db(data / "ctfforge.db", "head")
    with sqlite3.connect(data / "ctfforge.db") as conn:
        conn.execute("UPDATE alembic_version SET version_num = '9999_future'")
    conn.close()
    res = _launch(checkout, "--auth", "--data-dir", str(data))
    assert res.exit_code == 1
    assert "newer CTFForge version" in res.stderr
    assert "make db-init" not in res.stderr, "upgrading cannot fix a newer database"


def test_auth_mode_refuses_to_start_when_nobody_can_sign_in(checkout: Path, tmp_path: Path) -> None:
    data = tmp_path / "empty"
    _create_db(data / "ctfforge.db", "head")
    res = _launch(checkout, "--auth", "--data-dir", str(data))
    assert res.exit_code == 1
    assert "no active account" in res.stderr and f"make admin DATA_DIR={data}" in res.stderr


@pytest.mark.skipif(shutil.which("make") is None, reason="make is not installed")
def test_make_data_dir_only_applies_when_given_on_the_command_line(tmp_path: Path) -> None:
    make = ["/usr/bin/env", "-C", str(ROOT)]
    target = tmp_path / "custom"
    given = execute_argv([*make, "make", "-n", "db-init", f"DATA_DIR={target}"], cwd=tmp_path, limits=LIMITS)
    assert given.exit_code == 0 and f'"{target}/blobs"' in given.stdout
    inherited = execute_argv(
        [*make, f"DATA_DIR={target}", "make", "-n", "db-init"], cwd=tmp_path, limits=LIMITS,
    )
    assert inherited.exit_code == 0
    assert str(target) not in inherited.stdout and '"data/blobs"' in inherited.stdout


@pytest.mark.parametrize(
    ("stubs", "expected"),
    [
        ({}, ["Python 3.12 or newer", "Node.js 22.12 or newer with npm"]),
        ({"python3": "exit 1", "node": "exit 0", "npm": "exit 0"}, ["Python 3.12 or newer (found"]),
        ({"python3": "exit 0", "node": "exit 1", "npm": "exit 0"}, ["Node.js 22.12 or newer (found"]),
    ],
)
def test_prerequisite_check_lists_every_problem_with_a_fix(
    tmp_path: Path, stubs: dict[str, str], expected: list[str],
) -> None:
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    for name, body in stubs.items():
        stub = fake_bin / name
        stub.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
        stub.chmod(0o755)
    res = execute_argv(
        ["/usr/bin/env", f"PATH={fake_bin}", "/bin/bash", str(ROOT / "scripts" / "check_prereqs.sh")],
        cwd=tmp_path, limits=LIMITS,
    )
    assert res.exit_code == 1
    for text in expected:
        assert text in res.stderr
    assert res.stderr.count("Missing:") == res.stderr.count("Fix:") == len(expected)


def _answers(monkeypatch: pytest.MonkeyPatch, *answers: str) -> None:
    remaining = iter(answers)
    monkeypatch.setattr(cli.getpass, "getpass", lambda _prompt: next(remaining))


def test_create_admin_rejects_typos_and_short_passwords_without_a_traceback(
    test_settings: Settings, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(cli, "get_settings", lambda: test_settings)
    argv = ["create-admin", "--username", "admin"]
    db_path = Path(test_settings.database_url.removeprefix("sqlite:///"))

    _answers(monkeypatch, "synthetic-pass-1", "synthetic-pass-2")
    assert cli.main(argv) == 1
    assert "do not match" in capsys.readouterr().err
    _answers(monkeypatch, "short", "short")
    assert cli.main(argv) == 1
    assert "at least 8 characters" in capsys.readouterr().err
    assert not db_path.exists(), "a rejected password must not touch the database"

    _answers(monkeypatch, "synthetic-pass-1", "synthetic-pass-1")
    assert cli.main(argv) == 0
    out = capsys.readouterr().out
    assert "Created admin user 'admin'" in out and "synthetic-pass-1" not in out


@pytest.fixture()
def preflight(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.syspath_prepend(str(ROOT / "scripts"))
    import preflight_check

    return preflight_check


def test_preflight_does_not_report_success_when_the_sandbox_is_down(
    preflight, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    """Regression: v0.1.0 listed every tool as present and exited 0 with no working sandbox."""
    down = {"available": False, "bwrap": False, "seccomp": False, "engine": "none", "reason": "bwrap binary not found"}
    monkeypatch.setattr(executor, "_ALLOW_UNCONFINED", False)
    monkeypatch.setattr(executor, "probe_confinement", lambda *_a, **_kw: dict(down))
    monkeypatch.setattr(preflight, "probe_confinement", lambda *_a, **_kw: dict(down))
    monkeypatch.setattr(preflight.TOOL_REGISTRY["file"].__class__, "resolve_binary", lambda self: self.binary_candidates[0])

    assert preflight.main(tmp_path) == 2
    text = capsys.readouterr().out
    assert "Tools: 0 of 11 passed" in text
    assert "no analysis tool will run" in text and "bwrap binary not found" in text
    assert "Result: ready" not in text

    assert preflight.main(tmp_path, as_json=True) == 2
    report = json.loads(capsys.readouterr().out)
    assert {tool["state"] for tool in report["tool_verification"].values()} == {"sandbox_unavailable"}


def test_preflight_treats_missing_tools_as_optional_and_loose_permissions_as_blocking(
    preflight, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    ok = {"available": True, "bwrap": True, "seccomp": True, "engine": "bwrap+seccomp", "reason": None}
    monkeypatch.setattr(preflight, "probe_confinement", lambda *_a, **_kw: dict(ok))
    monkeypatch.setattr(preflight.TOOL_REGISTRY["file"].__class__, "resolve_binary", lambda self: None)
    assert preflight.main(tmp_path) == 0
    text = capsys.readouterr().out
    assert "Install the pdfid package" in text and "11 optional tool(s)" in text

    env_file = tmp_path / ".env"
    env_file.write_text("dummy=1\n", encoding="utf-8")
    os.chmod(env_file, 0o644)
    assert preflight.main(tmp_path) == 1
    text = capsys.readouterr().out
    assert f"chmod 600 {env_file}" in text and "dummy" not in text
