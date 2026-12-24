"""Integration tests for Phase 1 auth, users, settings, audit, and health APIs."""

from __future__ import annotations

from fastapi.testclient import TestClient
from sqlalchemy import select

from app.db.models import SessionRecord, Setting


def test_health_endpoint(client: TestClient) -> None:
    resp = client.get("/api/v1/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["service"] == "ctfforge"
    assert body["run_mode"] == "test"


def test_login_me_and_logout_lifecycle(client: TestClient) -> None:
    login_resp = client.post(
        "/api/v1/auth/login",
        json={"username": "admin", "password": "AdminPass123!"},
    )
    assert login_resp.status_code == 200
    data = login_resp.json()
    assert data["user"]["username"] == "admin"
    assert data["user"]["role"] == "admin"
    csrf = data["csrf_token"]
    assert csrf

    # Raw session token must not match stored hash in DB
    cookie_val = login_resp.cookies.get("ctfforge_session")
    assert cookie_val
    with client.app.state.session_factory() as db:  # type: ignore[union-attr]
        sess = db.scalar(select(SessionRecord))
        assert sess is not None
        assert sess.token_hash != cookie_val

    me_resp = client.get("/api/v1/auth/me")
    assert me_resp.status_code == 200
    assert me_resp.json()["username"] == "admin"

    logout_resp = client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf})
    assert logout_resp.status_code == 200

    # Session is revoked
    assert client.get("/api/v1/auth/me").status_code == 401


def test_admin_creates_user_and_member_cannot(
    admin_client: tuple[TestClient, str],
    member_client: tuple[TestClient, str],
) -> None:
    a_cli, a_csrf = admin_client
    m_cli, m_csrf = member_client

    # Member cannot list or create users
    assert m_cli.get("/api/v1/users").status_code == 403
    assert (
        m_cli.post(
            "/api/v1/users",
            json={"username": "eve", "password": "Password123!", "role": "member"},
            headers={"X-CSRF-Token": m_csrf},
        ).status_code
        == 403
    )

    # Admin creates a new member
    create_resp = a_cli.post(
        "/api/v1/users",
        json={"username": "teammate1", "password": "TeammatePass123!", "role": "member"},
        headers={"X-CSRF-Token": a_csrf},
    )
    assert create_resp.status_code == 201
    assert create_resp.json()["username"] == "teammate1"

    list_resp = a_cli.get("/api/v1/users")
    assert list_resp.status_code == 200
    assert any(u["username"] == "teammate1" for u in list_resp.json()["items"])


def test_secret_settings_encrypted_and_never_exposed_on_read(
    admin_client: tuple[TestClient, str],
) -> None:
    cli, csrf = admin_client

    pub_resp = cli.put(
        "/api/v1/settings",
        json={"key": "platform_name", "value": "CTFForge Lab", "is_secret": False},
        headers={"X-CSRF-Token": csrf},
    )
    assert pub_resp.status_code == 200

    sec_resp = cli.put(
        "/api/v1/settings",
        json={"key": "gemini_api_key", "value": "super-secret-api-key-999", "is_secret": True},
        headers={"X-CSRF-Token": csrf},
    )
    assert sec_resp.status_code == 200
    assert sec_resp.json()["value"] == "[REDACTED]"

    # Read API must omit secret settings completely
    list_resp = cli.get("/api/v1/settings")
    assert list_resp.status_code == 200
    keys = [item["key"] for item in list_resp.json()["items"]]
    assert "platform_name" in keys
    assert "gemini_api_key" not in keys

    # Verify encrypted at rest in DB
    with cli.app.state.session_factory() as db:  # type: ignore[union-attr]
        row = db.scalar(select(Setting).where(Setting.key == "gemini_api_key"))
        assert row is not None
        assert row.value_json is None
        assert row.value_encrypted is not None
        assert "super-secret-api-key-999" not in row.value_encrypted

    # Verify audit log recorded event without exposing secret value
    audit_resp = cli.get("/api/v1/audit")
    assert audit_resp.status_code == 200
    assert "super-secret-api-key-999" not in audit_resp.text
