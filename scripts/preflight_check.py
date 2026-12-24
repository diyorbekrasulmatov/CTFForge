"""Read-only CTFForge operational preflight & environment readiness checker.

Inspects runtime dependencies, SQLite FTS5 support, allowlisted offline tool binaries,
reserved port compliance, production config guardrails, data/secret file permissions,
and host container tooling without mutating data or printing any secrets.
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import stat
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BACKEND = ROOT / "backend"
if str(BACKEND) not in sys.path:
    sys.path.insert(0, str(BACKEND))

from cryptography.fernet import Fernet  # noqa: E402

from app.config import JobBackendType, RunMode, Settings  # noqa: E402
from runner.confinement import has_bwrap_binary  # noqa: E402
from runner.executor import is_full_confinement_available, probe_confinement  # noqa: E402
from runner.registry.tools import TOOL_REGISTRY  # noqa: E402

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


def main(root_dir: Path = ROOT) -> int:
    report = run_preflight(root_dir)
    print(json.dumps(report, indent=2, sort_keys=True))
    if not (
        report["sqlite_fts5"]
        and report["prod_fail_closed_guard"]
        and report["passwordless_fail_closed_guard"]
        and report["reserved_ports_clear"]
        and report["data_permissions_ok"]
    ):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
