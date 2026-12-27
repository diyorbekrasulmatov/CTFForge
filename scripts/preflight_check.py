"""Read-only CTFForge operational preflight & environment readiness checker.

Inspects runtime dependencies, SQLite FTS5 support, allowlisted offline tool binaries,
reserved port compliance, production config guardrails, data/secret file permissions,
and host container tooling without mutating data or printing any secrets.

Exit codes: 0 = ready; 1 = fix something before starting; 2 = CTFForge starts, but the sandbox is
unavailable so no analysis tool will run. Missing optional tools never change the exit code.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sqlite3
import stat
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BACKEND = ROOT / "backend"
if str(BACKEND) not in sys.path:
    sys.path.insert(0, str(BACKEND))

from cryptography.fernet import Fernet  # noqa: E402

from app.config import JobBackendType, RunMode, Settings  # noqa: E402
from runner.confinement import has_bwrap_binary  # noqa: E402
from runner.executor import (  # noqa: E402
    describe_tool_state,
    is_full_confinement_available,
    probe_confinement,
    probe_tool_version,
)
from runner.registry.tools import TOOL_REGISTRY  # noqa: E402
from runner.validators import offline_tools  # noqa: E402

RESERVED_PORTS = frozenset({3000, 5173, 8000, 9001})


def check_sqlite_fts5() -> bool:
    conn = sqlite3.connect(":memory:")
    try:
        conn.execute("CREATE VIRTUAL TABLE _t USING fts5(x)")
        return True
    except sqlite3.Error:
        return False
    finally:
        conn.close()


def check_offline_tools() -> dict[str, bool]:
    return {
        tool_id: (spec.resolve_binary() is not None)
        for tool_id, spec in sorted(TOOL_REGISTRY.items())
    }


def verify_offline_tools(confinement: dict[str, object]) -> dict[str, dict[str, object]]:
    """Run each installed tool's version command under the enforced policy, in a throwaway directory."""
    verified: dict[str, dict[str, object]] = {}
    with tempfile.TemporaryDirectory(prefix="ctfforge-preflight-") as tmp:
        for spec in offline_tools():
            probe = probe_tool_version(spec, Path(tmp) / "work")
            state, detail = describe_tool_state(spec, probe, confinement=confinement)
            verified[spec.tool_id] = {"state": state, "detail": detail, "version": probe["version"]}
    return verified


def check_host_ops_binaries() -> dict[str, bool]:
    return {
        name: (shutil.which(name) is not None)
        for name in ("docker", "podman", "caddy", "psql", "pg_dump", "redis-server", "chromium", "chromedriver")
    }


def check_data_permissions(root_dir: Path = ROOT) -> dict[str, str]:
    result: dict[str, str] = {}
    for rel in ("data", "data/blobs", "data/work", "data/ctfforge.db", ".env"):
        p = root_dir / rel
        if not os.path.lexists(p):
            result[rel] = "absent"
            continue
        st = os.lstat(p)
        if stat.S_ISLNK(st.st_mode):
            result[rel] = "symlink"
            continue
        mode = stat.S_IMODE(st.st_mode)
        expected = 0o700 if stat.S_ISDIR(st.st_mode) else 0o600
        result[rel] = "ok" if mode == expected else f"mode_{oct(mode)}"
    return result


def check_prod_fail_closed_guard() -> bool:
    """Verify Settings.validate_runtime_security() fails closed on EVERY insecure prod condition."""
    valid = {
        "_env_file": None,
        "run_mode": RunMode.PROD,
        "secret_key": "a" * 48,
        "encryption_keys": [Fernet.generate_key().decode("ascii")],
        "database_url": "postgresql+psycopg://ctfforge:pw@postgres:5432/ctfforge",
        "debug": False,
        "auth_enabled": True,
        "allow_host_execution": False,
        "cookie_secure": True,
    }
    overrides = (
        {"secret_key": "change-me"},
        {"encryption_keys": []},
        {"database_url": "sqlite:///tmp/bad.db"},
        {"debug": True},
        {"auth_enabled": False},
        {"allow_host_execution": True},
        {"cookie_secure": False},
    )
    for bad in overrides:
        try:
            Settings(**{**valid, **bad}).validate_runtime_security()
            return False
        except (ValueError, RuntimeError):
            continue
    return True


def check_passwordless_fail_closed_guard() -> bool:
    """Verify Settings.validate_runtime_security() fails closed for unsupported passwordless configs."""
    valid_local = {
        "_env_file": None,
        "run_mode": RunMode.DEV_LOCAL,
        "secret_key": "a" * 48,
        "encryption_keys": [Fernet.generate_key().decode("ascii")],
        "database_url": "sqlite:///tmp/ctfforge-preflight.db",
        "job_backend": JobBackendType.INLINE,
        "api_host": "127.0.0.1",
        "api_port": 8080,
        "allowed_origins": ["http://127.0.0.1:8080", "http://localhost:8080"],
        "debug": False,
        "auth_enabled": False,
        "cookie_secure": False,
    }
    try:
        Settings(**valid_local).validate_runtime_security()
    except (ValueError, RuntimeError):
        return False

    bad_overrides = (
        {"run_mode": RunMode.PROD, "allow_host_execution": False, "cookie_secure": True,
         "database_url": "postgresql+psycopg://ctfforge:pw@postgres:5432/ctfforge"},
        {"run_mode": RunMode.DEV_DOCKER},
        {"api_host": "0.0.0.0"},
        {"api_host": "192.168.1.10"},
        {"allowed_origins": ["https://example.com"]},
        {"allowed_origins": ["*"]},
        {"job_backend": JobBackendType.RQ},
        {"debug": True},
        {"cookie_secure": True},
        {"database_url": "postgresql+psycopg://ctfforge:pw@postgres:5432/ctfforge"},
    )
    for bad in bad_overrides:
        try:
            Settings(**{**valid_local, **bad}).validate_runtime_security()
            return False
        except (ValueError, RuntimeError):
            continue
    return True


def run_preflight(root_dir: Path = ROOT) -> dict[str, object]:
    settings = Settings(_env_file=None)
    port_ok = settings.api_port not in RESERVED_PORTS and settings.ui_port not in RESERVED_PORTS
    perms = check_data_permissions(root_dir)
    perms_ok = all(v in ("ok", "absent") for v in perms.values())
    confinement_probe = probe_confinement()
    return {
        "python_version": sys.version.split()[0],
        "sqlite_fts5": check_sqlite_fts5(),
        "prod_fail_closed_guard": check_prod_fail_closed_guard(),
        "passwordless_fail_closed_guard": check_passwordless_fail_closed_guard(),
        "reserved_ports_clear": port_ok,
        "data_permissions_ok": perms_ok,
        "offline_tools": check_offline_tools(),
        "tool_verification": verify_offline_tools(confinement_probe),
        "bwrap_available": has_bwrap_binary(),
        "confinement_probe": confinement_probe,
        "confinement_full": is_full_confinement_available(confinement_probe),
        "host_ops_binaries": check_host_ops_binaries(),
        "data_permissions": perms,
        "verified_runtime_scope": "single-process FastAPI (--workers 1) + SQLite WAL + InlineJobBackend",
        "unverified_scaffolds": [
            "multi-worker uvicorn (--workers > 1)",
            "live PostgreSQL + Redis + RQJobBackend containers",
            "Caddy TLS reverse proxy container",
            "remote server deployment",
        ],
    }


def find_blocking_problems(report: dict[str, object], root_dir: Path = ROOT) -> list[str]:
    """Return problems that must be fixed before CTFForge can be trusted to start."""
    problems = []
    if not report["sqlite_fts5"]:
        problems.append("Python's SQLite has no FTS5 support. Install a Python build that includes it.")
    if not (report["prod_fail_closed_guard"] and report["passwordless_fail_closed_guard"]):
        problems.append("A security startup guard did not reject an unsafe configuration. Do not use this copy.")
    if not report["reserved_ports_clear"]:
        problems.append("CTFFORGE_API_PORT or CTFFORGE_UI_PORT is reserved. Use another port, e.g. 8080.")
    permissions: dict[str, str] = report["data_permissions"]  # type: ignore[assignment]
    for rel, status in permissions.items():
        if status == "symlink":
            problems.append(f"{rel} is a symbolic link. Replace it with a real file or folder.")
        elif status.startswith("mode_"):
            mode = "600" if rel in (".env", "data/ctfforge.db") else "700"
            problems.append(f"Other users can access {rel}. Run: chmod {mode} {root_dir / rel}")
    return problems


def exit_code_for(report: dict[str, object], problems: list[str]) -> int:
    if problems:
        return 1
    return 0 if report["confinement_full"] else 2


def render_summary(report: dict[str, object], problems: list[str]) -> str:
    """Plain-language report for a first-time user. Use --json for every raw field."""
    permissions: dict[str, str] = report["data_permissions"]  # type: ignore[assignment]
    tools: dict[str, dict[str, object]] = report["tool_verification"]  # type: ignore[assignment]
    confinement: dict[str, object] = report["confinement_probe"]  # type: ignore[assignment]
    ready = sum(1 for tool in tools.values() if tool["state"] == "ready")

    lines = [
        "CTFForge preflight (read-only)",
        "",
        f"  Python          {report['python_version']}",
        f"  SQLite FTS5     {'ok' if report['sqlite_fts5'] else 'missing'}",
        f"  Settings (.env) {'found' if permissions['.env'] != 'absent' else 'not created yet - run: make secrets'}",
        "  Database        "
        + ("found" if permissions["data/ctfforge.db"] != "absent" else "not created yet - run: make db-init"),
    ]
    if report["confinement_full"]:
        lines.append("  Sandbox         working (bwrap+seccomp test passed)")
    else:
        lines.append(f"  Sandbox         unavailable - {confinement.get('reason') or 'test failed'}")

    lines += ["", f"Tools: {ready} of {len(tools)} passed a version check inside the sandbox"]
    for tool_id, tool in tools.items():
        label = str(tool["state"]).replace("_", " ")
        lines.append(f"  {tool_id:<14} {label:<20} {tool['version'] or tool['detail'] or ''}".rstrip())
    lines += ["  A passed check shows the tool starts. It does not show that a job on your file will succeed.", ""]

    if problems:
        lines.append("Result: fix this before starting CTFForge")
        lines += [f"  - {problem}" for problem in problems]
    elif not report["confinement_full"]:
        lines.append("Result: CTFForge can start, but no analysis tool will run until the sandbox works.")
        lines.append("  Install bubblewrap (sudo apt install bubblewrap) if it is missing.")
        lines.append("  If it is installed, unprivileged user namespaces are probably disabled on this system.")
        lines.append("  See 'Sandbox unavailable' in docs/ENVIRONMENT.md.")
    elif ready < len(tools):
        lines.append(f"Result: ready. {len(tools) - ready} optional tool(s) above are not usable yet.")
    else:
        lines.append("Result: ready.")
    return "\n".join(lines)


def main(root_dir: Path = ROOT, *, as_json: bool = False) -> int:
    report = run_preflight(root_dir)
    problems = find_blocking_problems(report, root_dir)
    print(json.dumps(report, indent=2, sort_keys=True) if as_json else render_summary(report, problems))
    return exit_code_for(report, problems)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Read-only CTFForge readiness check")
    parser.add_argument("--json", action="store_true", help="print the full machine-readable report")
    raise SystemExit(main(as_json=parser.parse_args().json))
