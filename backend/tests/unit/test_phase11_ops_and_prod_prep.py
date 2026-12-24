"""Unit & operational verification tests for Phase 11 Production Readiness (disposable fixtures only)."""

from __future__ import annotations

import json
import os
import sqlite3
import stat
import sys
import tarfile
import threading
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from app.config import RunMode, Settings
from app.main import _SECURITY_HEADERS
from worker.main import _poll_redis_cancel

ROOT = Path(__file__).resolve().parents[3]


def test_prod_fail_closed_validation_rejects_insecure_configs() -> None:
    from cryptography.fernet import Fernet

    valid_fernet = Fernet.generate_key().decode("ascii")
    valid_secret = "a" * 48
    valid_pg = "postgresql+psycopg://ctfforge:pw@postgres:5432/ctfforge"

    Settings(
        _env_file=None,
        run_mode=RunMode.PROD,
        secret_key=valid_secret,
        encryption_keys=[valid_fernet],
        database_url=valid_pg,
        debug=False,
        auth_enabled=True,
        allow_host_execution=False,
        cookie_secure=True,
    ).validate_runtime_security()

    bad_overrides = [
        {"secret_key": "change-me"},
        {"encryption_keys": []},
        {"database_url": "sqlite:///tmp/prod.db"},
        {"debug": True},
        {"auth_enabled": False},
        {"allow_host_execution": True},
        {"cookie_secure": False},
    ]
    base_kwargs = {
        "_env_file": None,
        "run_mode": RunMode.PROD,
        "secret_key": valid_secret,
        "encryption_keys": [valid_fernet],
        "database_url": valid_pg,
        "debug": False,
        "auth_enabled": True,
        "allow_host_execution": False,
        "cookie_secure": True,
    }
    for override in bad_overrides:
        kwargs = {**base_kwargs, **override}
        with pytest.raises((ValueError, RuntimeError)):
            Settings(**kwargs).validate_runtime_security()


def test_compose_dockerignore_and_caddy_static_security_invariants() -> None:
    dockerignore = (ROOT / ".dockerignore").read_text(encoding="utf-8")
    compose = (ROOT / "compose.yaml").read_text(encoding="utf-8")
    compose_prod = (ROOT / "compose.prod.yaml").read_text(encoding="utf-8")
    caddy = (ROOT / "docker" / "Caddyfile").read_text(encoding="utf-8")
    backend_df = (ROOT / "docker" / "backend.Dockerfile").read_text(encoding="utf-8")
    worker_df = (ROOT / "docker" / "worker.Dockerfile").read_text(encoding="utf-8")

    # .dockerignore prevents host secrets/data/venvs/node_modules entering build contexts
    for ignored in (".env", "data", "_reference", "backend/.venv", "frontend/node_modules", "frontend/dist"):
        assert ignored in dockerignore

    # Worker, postgres, and redis share offline_internal (internal: true); worker gated by experimental profile
    assert "offline_internal:" in compose
    assert "internal: true" in compose
    assert "rq-experimental" in compose
    assert "healthcheck:" in compose
    assert "noexec,nosuid,nodev" in compose

    # Production compose populates frontend_dist via read-only network_mode:none frontend-init
    assert "frontend-init:" in compose_prod
    assert "network_mode: none" in compose_prod
    assert "service_completed_successfully" in compose_prod
    assert '"127.0.0.1:8443:8443"' in compose_prod

    # Reserved ports are never bound
    for forbidden in (":5173", ":3000", ":8000", ":9001"):
        assert forbidden not in compose
        assert forbidden not in compose_prod
        assert forbidden not in caddy

    # libpq5 installed for pure-Python psycopg, non-interactive apt-get install, single-worker pin, non-root users
    assert "libpq5" in backend_df and "tshark" in backend_df
    assert "libpq5" in worker_df and "tshark" in worker_df
    assert "&& DEBIAN_FRONTEND=noninteractive apt-get install" in backend_df
    assert "&& DEBIAN_FRONTEND=noninteractive apt-get install" in worker_df
    assert '"--workers", "1"' in backend_df
    assert "USER ctfforge" in backend_df and "USER ctfforge" in worker_df

    # Caddyfile security headers match FastAPI _SECURITY_HEADERS verbatim and support 50 MiB uploads
    assert "max_size 55MB" in caddy
    for header, value in _SECURITY_HEADERS.items():
        assert f'{header} "{value}"' in caddy


def test_worker_midflight_redis_cancel_polling_and_error_resilience() -> None:
    redis_mock = MagicMock()
    calls = {"n": 0}

    def fake_get(_key: str):
        calls["n"] += 1
        if calls["n"] == 1:
            raise ConnectionError("transient redis blip")
        return b"1" if calls["n"] >= 3 else None

    redis_mock.get.side_effect = fake_get
    cancel_ev = threading.Event()
    stop_ev = threading.Event()
    t = threading.Thread(
        target=_poll_redis_cancel,
        args=(redis_mock, "ctfforge:cancel:test-job", cancel_ev, stop_ev, 0.02),
        daemon=True,
    )
    t.start()
    try:
        assert cancel_ev.wait(timeout=1.0) is True
    finally:
        stop_ev.set()
        t.join(timeout=1.0)


def test_preflight_check_clean_and_fails_on_loose_permissions(tmp_path: Path) -> None:
    sys.path.insert(0, str(ROOT / "scripts"))
    try:
        import preflight_check  # type: ignore[import-not-found]

        report = preflight_check.run_preflight()
        assert report["sqlite_fts5"] is True
        assert report["prod_fail_closed_guard"] is True
        assert report["reserved_ports_clear"] is True
        assert report["data_permissions_ok"] is True
        serialized = json.dumps(report)
        assert "CTFFORGE_SECRET_KEY=" not in serialized
        assert "CTFFORGE_ENCRYPTION_KEYS=" not in serialized

        # Loose .env permissions must cause preflight main() to return non-zero
        bad_root = tmp_path / "loose_env"
        bad_root.mkdir(mode=0o700)
        loose_env = bad_root / ".env"
        loose_env.write_text("dummy=1\n", encoding="utf-8")
        os.chmod(loose_env, 0o644)
        assert preflight_check.main(bad_root) == 1
    finally:
        sys.path.remove(str(ROOT / "scripts"))


def test_backup_and_restore_scripts_roundtrip_and_security_guards(tmp_path: Path) -> None:
    """Exercise scripts/backup.sh and scripts/restore.sh purely on disposable SQLite WAL + blobs."""
    from runner.executor import execute_argv
    from runner.limits import ResourceLimits

    limits = ResourceLimits(cpu_seconds=10, memory_mb=512, fsize_mb=32, wall_timeout_seconds=15)

    src_dir = tmp_path / "live_sim"
    src_blobs = src_dir / "blobs" / "ab"
    src_blobs.mkdir(parents=True)
    blob_payload = b"synthetic-backup-blob-payload-0123456789"
    (src_blobs / "ab1234").write_bytes(blob_payload)

    src_db = src_dir / "ctfforge.db"
    conn = sqlite3.connect(src_db)
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("CREATE TABLE sample (id INTEGER PRIMARY KEY, label TEXT NOT NULL)")
        conn.execute("INSERT INTO sample (label) VALUES ('ok-entry')")
        conn.commit()
    finally:
        conn.close()

    backup_root = tmp_path / "backups"
    res = execute_argv(
        [
            "/bin/bash",
            str(ROOT / "scripts" / "backup.sh"),
            "--output-dir",
            str(backup_root),
            "--db-path",
            str(src_db),
            "--blobs-dir",
            str(src_dir / "blobs"),
        ],
        cwd=tmp_path,
        limits=limits,
    )
    assert res.status == "succeeded" and res.exit_code == 0, res.stderr
    snap_dir = next(backup_root.glob("ctfforge-backup-*"))
    assert stat.S_IMODE(os.lstat(snap_dir).st_mode) == 0o700
    assert stat.S_IMODE(os.lstat(snap_dir / "ctfforge.db").st_mode) == 0o600

    # Restore into clean target directory
    restore_dir = tmp_path / "restored"
    res_restore = execute_argv(
        [
            "/bin/bash",
            str(ROOT / "scripts" / "restore.sh"),
            "--backup-dir",
            str(snap_dir),
            "--target-dir",
            str(restore_dir),
        ],
        cwd=tmp_path,
        limits=limits,
    )
    assert res_restore.status == "succeeded" and res_restore.exit_code == 0, res_restore.stderr
    assert (restore_dir / "blobs" / "ab" / "ab1234").read_bytes() == blob_payload
    assert stat.S_IMODE(os.lstat(restore_dir / "ctfforge.db").st_mode) == 0o600
    conn2 = sqlite3.connect(restore_dir / "ctfforge.db")
    try:
        assert conn2.execute("SELECT label FROM sample").fetchall() == [("ok-entry",)]
    finally:
        conn2.close()

    # Refusing overwrite of non-empty target without --force-replace; --force-replace succeeds
    assert execute_argv(
        ["/bin/bash", str(ROOT / "scripts" / "restore.sh"), "--backup-dir", str(snap_dir), "--target-dir", str(restore_dir)],
        cwd=tmp_path,
        limits=limits,
    ).exit_code != 0
    assert execute_argv(
        ["/bin/bash", str(ROOT / "scripts" / "restore.sh"), "--backup-dir", str(snap_dir), "--target-dir", str(restore_dir), "--force-replace"],
        cwd=tmp_path,
        limits=limits,
    ).exit_code == 0

    # Truncated SHA256SUMS.txt (only listing metadata.txt) MUST fail closed
    orig_sums = (snap_dir / "SHA256SUMS.txt").read_text(encoding="utf-8")
    meta_only = "\n".join(line for line in orig_sums.splitlines() if line.endswith("  metadata.txt")) + "\n"
    (snap_dir / "SHA256SUMS.txt").write_text(meta_only, encoding="utf-8")
    trunc_target = tmp_path / "trunc_target"
    assert execute_argv(
        ["/bin/bash", str(ROOT / "scripts" / "restore.sh"), "--backup-dir", str(snap_dir), "--target-dir", str(trunc_target)],
        cwd=tmp_path,
        limits=limits,
    ).exit_code != 0
    assert not trunc_target.exists()
    (snap_dir / "SHA256SUMS.txt").write_text(orig_sums, encoding="utf-8")

    # Symlink member inside blobs.tar MUST fail closed before touching target
    import hashlib

    bad_tar = snap_dir / "blobs.tar"
    with tarfile.open(bad_tar, "w") as tf:
        ti = tarfile.TarInfo("evil_link")
        ti.type = tarfile.SYMTYPE
        ti.linkname = "/etc/passwd"
        tf.addfile(ti)
    # Recompute SHA256SUMS.txt so tar validation itself is tested
    recomputed = []
    for fname in ("ctfforge.db", "blobs.tar", "metadata.txt"):
        h = hashlib.sha256((snap_dir / fname).read_bytes()).hexdigest()
        recomputed.append(f"{h}  {fname}")
    (snap_dir / "SHA256SUMS.txt").write_text("\n".join(recomputed) + "\n", encoding="utf-8")
    sym_target = tmp_path / "sym_target"
    assert execute_argv(
        ["/bin/bash", str(ROOT / "scripts" / "restore.sh"), "--backup-dir", str(snap_dir), "--target-dir", str(sym_target)],
        cwd=tmp_path,
        limits=limits,
    ).exit_code != 0
    assert not sym_target.exists()
