"""Administrator-managed mock provider credentials stay in the local vault."""

import secrets

from sqlalchemy import select

from app.db.models import AIProvider, AuditLog
from app.services.assistant_provider import mock_provider_ids


PATH = "/api/v1/settings/assistant/providers"


def test_replace_and_clear_mock_credentials(app, admin_client, monkeypatch):
    admin, csrf = admin_client
    headers = {"X-CSRF-Token": csrf, "X-Expected-Actor": admin.get("/api/v1/auth/me").json()["id"]}

    def unexpected_transport(*args, **kwargs):
        raise AssertionError("Unexpected provider invocation")

    monkeypatch.setattr("app.services.assistant_provider.propose", unexpected_transport)
    expected = [{"profile": profile, "has_credential": False} for profile in mock_provider_ids]
    initial = admin.get(PATH, headers=headers)
    assert initial.json() == expected and initial.headers["cache-control"] == "no-store"
    for credential in (secrets.token_urlsafe(32), secrets.token_urlsafe(24), None, None):
        result = admin.put(PATH, headers=headers, json={"profile": "gemini", "credential": credential})
        metadata = {"profile": "gemini", "has_credential": credential is not None}
        assert result.status_code == 200 and result.json() == metadata
        assert result.headers["cache-control"] == "no-store"
        statuses = admin.get(PATH, headers=headers).json()
        assert statuses == [metadata if item["profile"] == "gemini" else item for item in expected]
        with app.state.session_factory() as db:
            row = db.scalars(select(AIProvider)).one()
            assert not row.is_enabled and row.base_url is None
            if credential is None:
                assert row.api_key_encrypted is None
            else:
                assert row.api_key_encrypted != credential
                assert app.state.vault_cipher.decrypt(row.api_key_encrypted) == credential
            audit = db.scalars(select(AuditLog).where(
                AuditLog.action == "assistant.credential.updated"
            ).order_by(AuditLog.created_at.desc())).first()
            assert audit.target_id == "gemini"
            assert audit.metadata_json == {"has_credential": credential is not None}


def test_mock_credential_boundaries(app, client, member_client, admin_client):
    member, member_csrf = member_client
    admin, admin_csrf = admin_client
    valid = {"profile": "openai", "credential": secrets.token_urlsafe(16)}
    assert client.get(PATH).status_code == client.put(PATH, json=valid).status_code == 401
    assert member.get(PATH).status_code == 403
    assert member.put(PATH, headers={"X-CSRF-Token": member_csrf}, json=valid).status_code == 403
    assert admin.put(PATH, json=valid).status_code == 403
    headers = {"X-CSRF-Token": admin_csrf, "X-Expected-Actor": admin.get("/api/v1/auth/me").json()["id"]}
    other = {**headers, "X-Expected-Actor": member.get("/api/v1/auth/me").json()["id"]}
    assert admin.get(PATH, headers=other).status_code == 409
    assert admin.put(PATH, headers=other, json=valid).status_code == 409
    for body, status in [
        ({**valid, "profile": valid["credential"]}, 422), ({**valid, "profile": "demo"}, 422),
        ({**valid, "base_url": valid["credential"]}, 422), ({**valid, "credential": " "}, 422),
        ({**valid, "credential": ["invalid"]}, 422), ({"profile": "openai"}, 422),
        ({**valid, "credential": "x" * 1025}, 422), ({**valid, "credential": "x" * 2100}, 413),
    ]:
        response = admin.put(PATH, headers=headers, json=body)
        assert response.status_code == status and response.json()["error"]["details"] is None
        assert response.headers["cache-control"] == "no-store"
        assert valid["credential"] not in response.text
    with app.state.session_factory() as db:
        assert db.scalar(select(AIProvider)) is None


def test_tampered_mock_provider_and_missing_actor_rejected(app, admin_client):
    admin, csrf = admin_client
    headers = {"X-CSRF-Token": csrf, "X-Expected-Actor": admin.get("/api/v1/auth/me").json()["id"]}
    assert admin.get(PATH, headers={"X-CSRF-Token": csrf}).status_code == 409
    assert admin.put(PATH, headers={"X-CSRF-Token": csrf}, json={"profile": "gemini", "credential": None}).status_code == 409
    with app.state.session_factory() as db:
        db.add(AIProvider(
            name="Mock gemini",
            provider_type="gemini",
            model_name="demo",
            base_url="https://example.invalid",
            api_key_encrypted=app.state.vault_cipher.encrypt("dummy"),
            is_enabled=True,
        ))
        db.commit()
    statuses = {row["profile"]: row["has_credential"] for row in admin.get(PATH, headers=headers).json()}
    assert statuses["gemini"] is False
    assert admin.put(PATH, headers=headers, json={"profile": "gemini", "credential": None}).status_code == 409
