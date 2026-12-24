"""Phase 8 Wave R5 (Batch R5.1) regression tests for QA-A-05:
Constant-time login handling across nonexistent, inactive, locked, and active accounts.
"""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path
import statistics
import time
from typing import Any

from cryptography.fernet import Fernet
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.config import JobBackendType, RunMode, Settings
from app.core import crypto as core_crypto
from app.core.crypto import hash_password, verify_password_constant_time
from app.core.security import LoginRateLimiter
from app.db.base import Base, utc_now
from app.db.models import AuditLog, User
from app.main import create_app


def _build_r51_app(tmp_path: Path) -> FastAPI:
    db_file = tmp_path / "r51_auth.db"
    settings = Settings(
        run_mode=RunMode.TEST,
        debug=False,
        auth_enabled=True,
        allow_host_execution=True,
        secret_key="r51-test-secret-key-not-production-value-0001",
        encryption_keys=[Fernet.generate_key().decode("ascii")],
        database_url=f"sqlite:///{db_file}",
        storage_dir=tmp_path / "storage",
        workdir_dir=tmp_path / "workdir",
        job_backend=JobBackendType.INLINE,
        cookie_secure=False,
        login_rate_limit_attempts=5,
        login_rate_limit_window_seconds=60,
    )
    app = create_app(settings)
    Base.metadata.create_all(bind=app.state.engine)
    now = utc_now()
    with app.state.session_factory() as db:
        db.add_all(
            [
                User(
                    username="active_r51",
                    email="active@r51.local",
                    password_hash=hash_password("ActiveR51Valid!2026"),
                    role="member",
                    is_active=True,
                ),
                User(
                    username="inactive_r51",
                    email="inactive@r51.local",
                    password_hash=hash_password("InactiveR51Valid!2026"),
                    role="member",
                    is_active=False,
                ),
                User(
                    username="locked_r51",
                    email="locked@r51.local",
                    password_hash=hash_password("LockedR51Valid!2026"),
                    role="member",
                    is_active=True,
                    failed_login_count=5,
                    locked_until=now + timedelta(minutes=10),
                ),
            ]
        )
        db.commit()
    return app


def test_r51_qa_a_05_every_non_ratelimited_login_executes_argon2id_verification(
    tmp_path: Path,
    monkeypatch: Any,
) -> None:
    """QA-A-05: Nonexistent, inactive, locked, and active login paths each invoke Argon2id verify exactly once."""
    app = _build_r51_app(tmp_path)

    verify_calls: list[tuple[str, str]] = []
    real_hasher = core_crypto._PASSWORD_HASHER

    class _TrackingHasher:
        def verify(self, hash_str: str, password: str | bytes) -> bool:
            pw_str = password.decode("utf-8") if isinstance(password, bytes) else str(password)
            verify_calls.append((hash_str, pw_str))
            return real_hasher.verify(hash_str, password)

        def hash(self, password: str | bytes) -> str:
            return real_hasher.hash(password)

        def check_needs_rehash(self, hash_str: str) -> bool:
            return real_hasher.check_needs_rehash(hash_str)

    monkeypatch.setattr(core_crypto, "_PASSWORD_HASHER", _TrackingHasher())

    with TestClient(app) as cli:
        # 1. Nonexistent user -> executes Argon2id against _DUMMY_PASSWORD_HASH, returns 401
        verify_calls.clear()
        r_nonexist = cli.post(
            "/api/v1/auth/login",
            json={"username": "does_not_exist_r51", "password": "SomeProbePassword!1"},
        )
        assert r_nonexist.status_code == 401
        assert len(verify_calls) == 1
        assert verify_calls[0][0] == core_crypto._DUMMY_PASSWORD_HASH

        # 2. Inactive user with WRONG password -> executes Argon2id once, returns identical 401
        verify_calls.clear()
        r_inact_wrong = cli.post(
            "/api/v1/auth/login",
            json={"username": "inactive_r51", "password": "WrongPassword!1"},
        )
        assert r_inact_wrong.status_code == 401
        assert r_inact_wrong.json() == r_nonexist.json()
        assert len(verify_calls) == 1

        # 3. Inactive user with VALID password -> executes Argon2id once, still denied with identical 401
        verify_calls.clear()
        r_inact_valid = cli.post(
            "/api/v1/auth/login",
            json={"username": "inactive_r51", "password": "InactiveR51Valid!2026"},
        )
        assert r_inact_valid.status_code == 401
        assert r_inact_valid.json() == r_nonexist.json()
        assert r_inact_valid.cookies.get("ctfforge_session") is None
        assert len(verify_calls) == 1

        # 4. Locked user with WRONG password -> executes Argon2id once, does NOT extend lockout, returns identical 401
        with app.state.session_factory() as db:
            locked_before = db.scalar(select(User).where(User.username == "locked_r51"))
            assert locked_before is not None
            orig_locked_until = locked_before.locked_until
            orig_fail_count = locked_before.failed_login_count

        verify_calls.clear()
        r_locked_wrong = cli.post(
            "/api/v1/auth/login",
            json={"username": "locked_r51", "password": "WrongPassword!1"},
        )
        assert r_locked_wrong.status_code == 401
        assert r_locked_wrong.json() == r_nonexist.json()
        assert len(verify_calls) == 1

        # 5. Locked user with VALID password -> executes Argon2id once, still denied with identical 401
        verify_calls.clear()
        r_locked_valid = cli.post(
            "/api/v1/auth/login",
            json={"username": "locked_r51", "password": "LockedR51Valid!2026"},
        )
        assert r_locked_valid.status_code == 401
        assert r_locked_valid.json() == r_nonexist.json()
        assert r_locked_valid.cookies.get("ctfforge_session") is None
        assert len(verify_calls) == 1

        with app.state.session_factory() as db:
            locked_after = db.scalar(select(User).where(User.username == "locked_r51"))
            assert locked_after is not None
            assert locked_after.locked_until == orig_locked_until
            assert locked_after.failed_login_count == orig_fail_count
            locked_audits = db.scalars(
                select(AuditLog).where(
                    AuditLog.action == "auth.login.account_locked",
                    AuditLog.target_id == "locked_r51",
                )
            ).all()
            assert len(locked_audits) == 2

        # 6. Active user with WRONG password -> executes Argon2id once, returns identical 401
        verify_calls.clear()
        r_act_wrong = cli.post(
            "/api/v1/auth/login",
            json={"username": "active_r51", "password": "WrongPassword!1"},
        )
        assert r_act_wrong.status_code == 401
        assert r_act_wrong.json() == r_nonexist.json()
        assert len(verify_calls) == 1

        # 7. Active user with VALID password -> executes Argon2id once, succeeds (200)
        verify_calls.clear()
        r_act_ok = cli.post(
            "/api/v1/auth/login",
            json={"username": "active_r51", "password": "ActiveR51Valid!2026"},
        )
        assert r_act_ok.status_code == 200
        assert len(verify_calls) == 1

        # 8. Rate-limited (429) requests short-circuit BEFORE Argon2id to preserve CPU/memory DoS protection
        app.state.login_rate_limiter = LoginRateLimiter(max_attempts=1, window_seconds=60)
        cli.post("/api/v1/auth/login", json={"username": "ratetest", "password": "WrongPassword!1"})
        verify_calls.clear()
        r_429 = cli.post("/api/v1/auth/login", json={"username": "ratetest", "password": "WrongPassword!1"})
        assert r_429.status_code == 429
        assert len(verify_calls) == 0


def test_r51_qa_a_05_timing_equivalence_and_malformed_hash_fallback(
    tmp_path: Path,
    monkeypatch: Any,
) -> None:
    """QA-A-05: Nonexistent, inactive, locked, and active wrong-password probes share Argon2id timing band."""
    # Direct helper fallback: even a corrupt/malformed stored hash executes dummy Argon2id work & fails closed
    dummy_calls = 0
    real_hasher = core_crypto._PASSWORD_HASHER

    class _DummyCountHasher:
        def verify(self, hash_str: str, password: str | bytes) -> bool:
            nonlocal dummy_calls
            if hash_str == core_crypto._DUMMY_PASSWORD_HASH:
                dummy_calls += 1
            return real_hasher.verify(hash_str, password)

        def hash(self, password: str | bytes) -> str:
            return real_hasher.hash(password)

        def check_needs_rehash(self, hash_str: str) -> bool:
            return real_hasher.check_needs_rehash(hash_str)

    monkeypatch.setattr(core_crypto, "_PASSWORD_HASHER", _DummyCountHasher())
    assert verify_password_constant_time("ValidLengthPass!1", "not-an-argon2-hash") is False
    assert dummy_calls == 1
    assert verify_password_constant_time("", None) is False
    assert dummy_calls == 2
    monkeypatch.undo()

    app = _build_r51_app(tmp_path)
    app.state.login_rate_limiter = LoginRateLimiter(max_attempts=100, window_seconds=60)

    samples: dict[str, list[float]] = {
        "nonexistent": [],
        "inactive": [],
        "locked": [],
        "active_wrong": [],
    }
    cases = [
        ("nonexistent", "ghost_user_r51", "TimingProbePass!2026"),
        ("inactive", "inactive_r51", "InactiveR51Valid!2026"),
        ("locked", "locked_r51", "LockedR51Valid!2026"),
        ("active_wrong", "active_r51", "TimingProbePass!2026"),
    ]

    with TestClient(app) as cli:
        # Warm-up run
        for _label, uname, pw in cases:
            r = cli.post("/api/v1/auth/login", json={"username": uname, "password": pw})
            assert r.status_code == 401

        for _ in range(3):
            for label, uname, pw in cases:
                t0 = time.perf_counter()
                r = cli.post("/api/v1/auth/login", json={"username": uname, "password": pw})
                elapsed = time.perf_counter() - t0
                assert r.status_code == 401
                samples[label].append(elapsed)

    medians = {k: statistics.median(v) for k, v in samples.items()}
    active_med = medians["active_wrong"]
    # Before R5.1, nonexistent/inactive/locked completed in <2ms (~25x-60x faster than ~50-120ms Argon2id).
    # Every path now runs full 64 MiB / 3-pass Argon2id (>10ms) and stays within the same order-of-magnitude band.
    for label, med in medians.items():
        assert med >= 0.010, f"{label} median {med:.4f}s suspiciously skipped Argon2id"
        ratio = med / active_med if active_med > 0 else 1.0
        assert 0.35 <= ratio <= 2.85, f"Timing skew detected ({label}={med:.4f}s vs active={active_med:.4f}s)"
