"""Offline administration only. No target lookup or connections."""

import uuid
from datetime import timedelta
from pathlib import Path

import pytest
import sqlalchemy as sa
from alembic import command
from alembic.config import Config
from pydantic import ValidationError

from app.api.v1 import scopes
from app.db.base import utc_now
from app.db.models import AuditLog, ReviewScope, User
from app.schemas.scopes import ScopeCreateRequest

PATH = "/api/v1/scopes"
FORM = {"target": "2001:db8:0::1", "tools": ["http_headers", "pcap_summary"],
        "duration_minutes": 15, "confirmed": True}


@pytest.mark.parametrize("replacement", [
    {"target": value} for value in (
        "127.0.0.1", "10.0.0.1", "172.17.0.1", "169.254.169.254", "192.168.0.1", "::",
        "::1", "::ffff:192.0.2.1", "fe80::1%eth0", "fc00::1", "ff00::1", "224.0.0.1",
        "100.64.0.1", "0.0.0.0", "fec0::1", "192.0.2.1/32", "example.invalid", "https://example.invalid",
        "192.0.2.1:443", "192.0.2.1\n", "192.0.2.01", "2" * 1000, 1,
    )
] + [
    {"tools": []}, {"tools": ["http_headers"] * 2}, {"tools": ["unknown"]},
    {"confirmed": False}, {"confirmed": 1}, {"confirmed": "true"}, {"duration_minutes": True},
    {"duration_minutes": 0}, {"duration_minutes": 1441}, {"worker_profile": "net"},
])
def test_invalid_scope(replacement):
    with pytest.raises(ValidationError):
        ScopeCreateRequest.model_validate({**FORM, **replacement})


def test_documentation_address():
    assert ScopeCreateRequest.model_validate({**FORM, "target": "3fff::1"}).target == "3fff::1"


def test_scope_migration(test_settings, monkeypatch):
    import app.config
    monkeypatch.setattr(app.config, "get_settings", lambda: test_settings)
    cfg = Config(str(Path(__file__).resolve().parents[2] / "alembic.ini"))
    cfg.set_main_option("sqlalchemy.url", test_settings.database_url)
    engine = sa.create_engine(test_settings.database_url)
    try:
        command.upgrade(cfg, "0007_offline_scopes")
        assert {c["name"] for c in sa.inspect(engine).get_columns("scopes")} == set(ReviewScope.__table__.columns.keys())
        command.downgrade(cfg, "0006_security_hardening_1")
        assert not sa.inspect(engine).has_table("scopes")
        assert sa.inspect(engine).has_table("users")
        command.upgrade(cfg, "0007_offline_scopes")
        assert sa.inspect(engine).has_table("scopes")
    finally:
        engine.dispose()


def test_confirmation_expiry_revocation_and_audit(app, admin_client, monkeypatch):
    client, csrf = admin_client
    client.headers["X-Expected-Actor"] = client.get("/api/v1/auth/me").json()["id"]
    headers = {"X-CSRF-Token": csrf}
    now = utc_now()
    monkeypatch.setattr(scopes, "utc_now", lambda: now)
    invalid = client.post(PATH, json={**FORM, "confirmed": False}, headers=headers)
    assert invalid.status_code == 422 and invalid.headers["cache-control"] == "no-store"
    assert FORM["target"] not in invalid.text and invalid.json()["error"]["details"] is None
    assert client.get(PATH).json() == {"items": [], "total": 0}
    response = client.post(PATH, json=FORM, headers=headers)
    assert response.status_code == 201 and response.headers["cache-control"] == "no-store"
    created = response.json()
    assert created["status"] == "active" and created["target"] == "2001:db8::1"
    assert created["tools"] == FORM["tools"]
    scope_id = uuid.UUID(created["id"])
    with app.state.session_factory() as db:
        row = db.get(ReviewScope, scope_id)
        assert row.confirmed_at == now and row.expires_at == now + timedelta(minutes=15)
        assert row.target_encrypted != created["target"] and row.target_encrypted not in response.text
    now += timedelta(minutes=15)
    page = client.get(PATH)
    assert page.headers["cache-control"] == "no-store"
    assert page.json()["items"][0]["status"] == "expired"
    revoke = f"{PATH}/{scope_id}/revoke"
    assert client.post(revoke).status_code == 403
    first = client.post(revoke, headers=headers).json()
    assert first["status"] == "revoked"
    now += timedelta(minutes=1)
    assert client.post(revoke, headers=headers).json() == first
    assert client.post(f"{PATH}/{uuid.uuid4()}/revoke", headers=headers).status_code == 404
    with app.state.session_factory() as db:
        logs = db.scalars(sa.select(AuditLog).where(AuditLog.target_type == "scope")).all()
        assert sorted(log.action for log in logs) == ["scope.confirmed", "scope.revoked"]
        assert all(log.target_id == str(scope_id) and not log.metadata_json for log in logs)


def test_scope_paging_swap_and_revocation(app, admin_client):
    client, csrf = admin_client
    client.headers["X-Expected-Actor"] = client.get("/api/v1/auth/me").json()["id"]
    headers = {"X-CSRF-Token": csrf}
    for i in range(1, 22):
        response = client.post(PATH, json={**FORM, "target": f"192.0.2.{i}"}, headers=headers)
        assert response.status_code == 201
    first = client.get(PATH).json()
    last = client.get(PATH + "?offset=20").json()
    assert first["total"] == 21 and len(first["items"]) == 20 and len(last["items"]) == 1
    rows = first["items"] + last["items"]
    assert len({item["id"] for item in rows}) == 21
    with app.state.session_factory() as db:
        a, b, c = [db.get(ReviewScope, uuid.UUID(item["id"])) for item in rows[:3]]
        a.target_encrypted = b.target_encrypted
        c.target_encrypted = "corrupt"
        db.commit()
    fresh = client.get(PATH).json()["items"]
    for item in [fresh[0], fresh[2]]:
        assert item["status"] == "unavailable" and item["target"] is None
        assert client.post(f"{PATH}/{item['id']}/revoke", headers=headers).json()["status"] == "revoked"
    assert fresh[1]["status"] == "active"


def test_scope_demotion_and_transaction_rollback(app, admin_client, monkeypatch):
    from fastapi import HTTPException
    client, csrf = admin_client
    client.headers["X-Expected-Actor"] = client.get("/api/v1/auth/me").json()["id"]
    headers = {"X-CSRF-Token": csrf}

    def fail(db, **kwargs):
        db.flush()
        raise HTTPException(503, "Audit unavailable")

    monkeypatch.setattr(scopes, "log_audit", fail)
    assert client.post(PATH, json=FORM, headers=headers).status_code == 503
    assert client.get(PATH).json()["total"] == 0
    with app.state.session_factory() as db:
        admin = db.scalar(sa.select(User).where(User.role == "admin"))
        admin.role = "member"
        db.commit()
    assert client.post(PATH, json=FORM, headers=headers).status_code == 403
    assert client.get(PATH).status_code == 403

def test_scope_rejects_cross_account_retries(admin_client):
    client, csrf = admin_client
    headers = {"X-CSRF-Token": csrf}
    assert client.post(PATH, headers=headers, json=FORM).status_code == 401
    actor = client.get("/api/v1/auth/me").json()["id"]
    client.headers["X-Expected-Actor"] = actor
    created = client.post(PATH, headers=headers, json=FORM).json()
    client.headers["X-Expected-Actor"] = str(uuid.uuid4())
    assert client.get(PATH).status_code == 401
    assert client.post(PATH, headers=headers, json=FORM).status_code == 401
    assert client.post(f"{PATH}/{created['id']}/revoke", headers=headers).status_code == 401
    client.headers["X-Expected-Actor"] = actor
    assert client.get(PATH).json() == {"items": [created], "total": 1}


def test_scope_actor_header_preflight(client):
    headers = {"Origin": "http://127.0.0.1:5174", "Access-Control-Request-Method": "POST",
               "Access-Control-Request-Headers": "content-type,x-csrf-token,x-expected-actor"}
    response = client.options(PATH, headers=headers)
    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == headers["Origin"]
    assert "x-expected-actor" in response.headers["access-control-allow-headers"].lower()
    assert client.options(PATH, headers={**headers, "Origin": "https://example.invalid"}).status_code == 400
