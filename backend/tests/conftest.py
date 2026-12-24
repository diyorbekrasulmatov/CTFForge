"""Shared pytest fixtures for CTFForge unit, integration, and security tests."""

from __future__ import annotations

import secrets
from pathlib import Path

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient

from app.config import JobBackendType, RunMode, Settings
from app.core.crypto import hash_password
from app.db.base import Base
from app.db.models import User
from app.main import create_app


@pytest.fixture()
def test_settings(tmp_path: Path) -> Settings:
    return Settings(
        run_mode=RunMode.TEST,
        debug=False,
        auth_enabled=True,
        allow_host_execution=True,
        secret_key=secrets.token_urlsafe(48),
        encryption_keys=[Fernet.generate_key().decode("ascii")],
        database_url=f"sqlite:///{tmp_path / 'test.db'}",
        job_backend=JobBackendType.INLINE,
        storage_dir=tmp_path / "blobs",
        workdir_dir=tmp_path / "work",
        allowed_origins=["http://testserver", "http://127.0.0.1:5174"],
        cookie_secure=False,
        login_rate_limit_attempts=5,
        login_rate_limit_window_seconds=60,
    )


@pytest.fixture()
def app(test_settings: Settings):
    application = create_app(test_settings)
    Base.metadata.create_all(bind=application.state.engine)
    with application.state.session_factory() as db:
        admin = User(
            username="admin",
            email="admin@ctfforge.local",
            password_hash=hash_password("AdminPass123!"),
            role="admin",
            is_active=True,
        )
        member = User(
            username="member",
            email="member@ctfforge.local",
            password_hash=hash_password("MemberPass123!"),
            role="member",
            is_active=True,
        )
        db.add_all([admin, member])
        db.commit()
    return application


@pytest.fixture()
def client(app) -> TestClient:
    with TestClient(app) as c:
        yield c


def login_and_get_csrf(client: TestClient, username: str, password: str) -> str:
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return str(resp.json()["csrf_token"])


@pytest.fixture()
def admin_client(app) -> tuple[TestClient, str]:
    with TestClient(app) as c:
        csrf = login_and_get_csrf(c, "admin", "AdminPass123!")
        yield c, csrf


@pytest.fixture()
def member_client(app) -> tuple[TestClient, str]:
    with TestClient(app) as c:
        csrf = login_and_get_csrf(c, "member", "MemberPass123!")
        yield c, csrf
