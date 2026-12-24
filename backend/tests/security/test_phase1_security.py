"""Security tests for Phase 1: auth enforcement, CSRF rejection, Origin checks, rate limiting."""

from __future__ import annotations

from fastapi.testclient import TestClient


def test_unauthenticated_requests_rejected(client: TestClient) -> None:
    for path in ("/api/v1/auth/me", "/api/v1/users", "/api/v1/settings", "/api/v1/audit"):
        resp = client.get(path)
        assert resp.status_code == 401
        assert "error" in resp.json()


def test_csrf_missing_or_invalid_rejected(admin_client: tuple[TestClient, str]) -> None:
    cli, _ = admin_client

    missing = cli.post(
        "/api/v1/users",
        json={"username": "nocsrf", "password": "Password123!", "role": "member"},
    )
    assert missing.status_code == 403
    assert missing.json()["error"]["code"] == "csrf_invalid"

    invalid = cli.post(
        "/api/v1/users",
        json={"username": "badcsrf", "password": "Password123!", "role": "member"},
        headers={"X-CSRF-Token": "forged-token"},
    )
    assert invalid.status_code == 403
    assert invalid.json()["error"]["code"] == "csrf_invalid"


def test_disallowed_origin_rejected(admin_client: tuple[TestClient, str]) -> None:
    cli, csrf = admin_client
    resp = cli.post(
        "/api/v1/users",
        json={"username": "evil", "password": "Password123!", "role": "member"},
        headers={"X-CSRF-Token": csrf, "Origin": "https://evil.example.com"},
    )
    assert resp.status_code == 403
    assert "Origin" in resp.json()["error"]["message"]


def test_login_rate_limiting_enforced(client: TestClient) -> None:
    for _ in range(5):
        resp = client.post(
            "/api/v1/auth/login",
            json={"username": "admin", "password": "WrongPassword!"},
        )
        assert resp.status_code == 401

    limited = client.post(
        "/api/v1/auth/login",
        json={"username": "admin", "password": "AdminPass123!"},
    )
    assert limited.status_code == 429
    assert limited.json()["error"]["code"] == "rate_limited"
