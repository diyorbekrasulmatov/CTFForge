"""Exercise the local assistant's disclosure, one-use consent and human decisions."""

import hashlib
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from threading import Barrier

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import event, func, select

from app.api.v1 import assistant
from app.db.base import utc_now
from app.db.models import (
    AIConsent, AIConversation, AIMessage, AIProposal, AIProvider, AuditLog, Challenge, ChallengeFile,
    Finding, Job, SessionRecord, User,
)
from tests.conftest import login_and_get_csrf


def _headers(client, csrf):
    return {"X-CSRF-Token": csrf, "X-Expected-Actor": client.get("/api/v1/auth/me").json()["id"]}


def _path(challenge_id):
    return f"/api/v1/challenges/{challenge_id}/assistant"


def _submission(preview):
    return {"token": preview["token"], "digest": preview["digest"], "confirmed": True}


def _count(db, model):
    return db.scalar(select(func.count()).select_from(model))


@pytest.fixture
def workspace(app, member_client):
    client, csrf = member_client
    headers = _headers(client, csrf)
    owner = uuid.UUID(headers["X-Expected-Actor"])
    with app.state.session_factory() as db:
        challenge = Challenge(title="Private fixture", slug="private-fixture",
                              description="Private description", created_by=owner)
        db.add(challenge)
        db.commit()
        return client, headers, challenge.id


@pytest.mark.parametrize(("mode", "approve"), [("assist", True), ("investigate", False)])
def test_preview_bytes_consent_and_human_decision(app, workspace, monkeypatch, mode, approve):
    client, headers, challenge_id = workspace
    base = _path(challenge_id)
    with app.state.session_factory() as db:
        db.add_all([
            ChallengeFile(challenge_id=challenge_id, original_filename="private-name.bin",
                          md5="a" * 32, sha1="b" * 40, sha256="c" * 64, size_bytes=10,
                          detected_mime="application/octet-stream", storage_relpath="unused"),
            Finding(challenge_id=challenge_id, title="Private observation", content="Private content"),
        ])
        db.commit()
    calls = []

    def capture(provider, body):
        calls.append((provider, body))
        return "review_notes"

    monkeypatch.setattr(assistant.assistant_provider, "propose", capture)
    result = client.post(base + "/preview", headers=headers, json={"mode": mode})
    assert result.status_code == 200
    assert result.headers["cache-control"] == "no-store"
    preview = result.json()
    expected = f'{{"has_files":true,"has_findings":true,"mode":"{mode}"}}'.encode("ascii")
    assert set(preview) == {"payload", "digest", "provider", "token", "expires_at"}
    assert preview["payload"].encode("utf8") == expected
    assert preview["provider"] == "demo" and not calls
    assert preview["digest"] == hashlib.sha256(expected).hexdigest()
    with app.state.session_factory() as db:
        consent = db.scalars(select(AIConsent)).one()
        assert consent.token_hash == hashlib.sha256(preview["token"].encode("ascii")).hexdigest()
        assert consent.payload_sha256 == preview["digest"] and consent.consumed_at is None
        assert consent.manifest_json == {"bytes": len(expected)}
        assert consent.expires_at == datetime.fromisoformat(preview["expires_at"])
        assert consent.expires_at == consent.created_at + timedelta(minutes=5)
        assert _count(db, AIMessage) == _count(db, AIProposal) == 0
    submitted = client.post(base + "/submit", headers=headers, json=_submission(preview))
    assert submitted.status_code == 200 and submitted.headers["cache-control"] == "no-store"
    assert calls == [("demo", expected)]
    proposal = submitted.json()
    assert proposal == {"id": proposal["id"], "recommendation": "review_notes", "status": "pending"}
    review_url = base + f"/proposals/{proposal['id']}/review"
    decision = client.post(review_url, headers=headers, json={"approve": approve})
    state = "approved" if approve else "rejected"
    assert decision.status_code == 200 and decision.json() == {**proposal, "status": state}
    assert client.post(review_url, headers=headers, json={"approve": not approve}).status_code == 409
    assert client.post(base + "/submit", headers=headers, json=_submission(preview)).status_code == 409
    with app.state.session_factory() as db:
        row = db.scalars(select(AIProposal)).one()
        assert row.reviewed_by == uuid.UUID(headers["X-Expected-Actor"])
        assert row.reviewed_at and row.status == state
        assert db.scalars(select(AIMessage)).one().content == "review_notes"
        assert db.scalars(select(AIConsent)).one().consumed_at
        assert _count(db, Job) == 0


def test_session_history_and_record_quota(app, workspace, admin_client, monkeypatch):
    client, headers, cid = workspace
    base = _path(cid)
    monkeypatch.setattr(assistant, "MAX_USER_CONSENTS", 1)
    draft = {"mode": "assist"}
    for _ in range(3):
        preview = client.post(base + "/preview", headers=headers, json=draft)
        assert preview.status_code == 200
    assert client.post(base + "/preview", headers=headers, json={"mode": "explain"}).status_code == 429
    saved = client.post(base + "/submit", headers=headers, json=_submission(preview.json())).json()
    page = client.get(base + "/proposals", headers=headers)
    assert page.status_code == 200 and page.headers["cache-control"] == "no-store"
    assert page.json() == [saved]
    assert client.get(base + "/proposals?offset=20", headers=headers).json() == []
    admin, csrf = admin_client
    assert admin.get(base + "/proposals", headers=_headers(admin, csrf)).json() == []
    assert client.post(base + "/preview", headers=headers, json=draft).status_code == 429
    with app.state.session_factory() as db:
        assert _count(db, AIConsent) == _count(db, AIConversation) == 1
        proposal = db.scalars(select(AIProposal)).one()
        assert proposal.status == "pending"
        assert proposal.reviewed_at is None and proposal.reviewed_by is None


def test_replacement_digest_expiry_and_changed_context(app, workspace, monkeypatch):
    client, headers, challenge_id = workspace
    base = _path(challenge_id)
    monkeypatch.setattr(assistant.assistant_provider, "propose",
                        lambda *_: pytest.fail("Unexpected provider call"))
    old = client.post(base + "/preview", headers=headers, json={"mode": "explain"}).json()
    fresh = client.post(base + "/preview", headers=headers, json={"mode": "explain"}).json()
    send = _submission(fresh)
    for wrong in [_submission(old), {**send, "digest": "0" * 64}]:
        assert client.post(base + "/submit", headers=headers, json=wrong).status_code == 409
    with app.state.session_factory() as db:
        assert _count(db, AIConsent) == _count(db, AIConversation) == 1
        db.add(Finding(challenge_id=challenge_id, title="New observation"))
        db.commit()
    assert client.post(base + "/submit", headers=headers, json=send).status_code == 409
    fresh = client.post(base + "/preview", headers=headers, json={"mode": "explain"}).json()
    monkeypatch.setattr(assistant, "utc_now", lambda: datetime.fromisoformat(fresh["expires_at"]))
    assert client.post(base + "/submit", headers=headers, json=_submission(fresh)).status_code == 409


def test_provider_error_burns_one_use_consent(app, workspace, monkeypatch):
    client, headers, challenge_id = workspace
    base = _path(challenge_id)
    attempts = []

    def fail(*args):
        attempts.append(True)
        raise ValueError("private response marker")

    monkeypatch.setattr(assistant.assistant_provider, "propose", fail)
    preview = client.post(base + "/preview", headers=headers, json={"mode": "explain"}).json()
    kwargs = {"headers": headers, "json": _submission(preview)}
    error = client.post(base + "/submit", **kwargs)
    assert error.status_code == 503 and "private response marker" not in error.text
    assert client.post(base + "/submit", **kwargs).status_code == 409
    assert attempts == [True]
    with app.state.session_factory() as db:
        assert db.scalars(select(AIConsent)).one().consumed_at
        assert _count(db, AIMessage) == _count(db, AIProposal) == 0


def test_concurrent_submission_and_decision(app, workspace, monkeypatch):
    client, headers, challenge_id = workspace
    base = _path(challenge_id)
    preview = client.post(base + "/preview", headers=headers, json={"mode": "explain"}).json()
    attempts = []

    def propose(*args):
        attempts.append(True)
        return "review_headers"

    monkeypatch.setattr(assistant.assistant_provider, "propose", propose)

    def race(url, requests):
        barrier = Barrier(len(requests))

        def post(body):
            barrier.wait(timeout=5)
            return client.post(url, headers=headers, json=body)

        with ThreadPoolExecutor(max_workers=len(requests)) as pool:
            results = list(pool.map(post, requests))
        assert sorted(r.status_code for r in results) == [200, 409]
        return next(r.json() for r in results if r.status_code == 200)

    proposal = race(base + "/submit", [_submission(preview)] * 2)
    assert attempts == [True]
    final = race(base + f"/proposals/{proposal['id']}/review", [{"approve": True}, {"approve": False}])
    with app.state.session_factory() as db:
        assert db.scalars(select(AIProposal)).one().status == final["status"]
        assert _count(db, AIMessage) == 1


def test_grant_audit_is_atomic_and_contains_only_the_consent_reference(app, workspace, monkeypatch):
    client, headers, cid = workspace
    base = _path(cid)
    preview = client.post(base + "/preview", headers=headers, json={"mode": "explain"}).json()
    body = _submission(preview)
    grants = select(AuditLog).where(AuditLog.action == "assistant.consent_granted")

    def audit_unavailable(*args, **kwargs):
        raise HTTPException(503, "Audit unavailable")

    with monkeypatch.context() as patch:
        patch.setattr(assistant, "log_audit", audit_unavailable)
        patch.setattr(assistant.assistant_provider, "propose", lambda *_: pytest.fail("Premature dispatch"))
        assert client.post(base + "/submit", headers=headers, json=body).status_code == 503
    with app.state.session_factory() as db:
        assert db.scalar(grants) is None
        assert db.scalars(select(AIConsent)).one().consumed_at is None
    assert client.post(base + "/submit", headers=headers, json=body).status_code == 200
    assert client.post(base + "/submit", headers=headers, json=body).status_code == 409
    with app.state.session_factory() as db:
        grant = db.scalars(grants).one()
        consent = db.scalars(select(AIConsent)).one()
        assert grant.actor_user_id == consent.user_id
        assert grant.target_type == "assistant_consent" and grant.target_id == str(consent.id)
        assert grant.metadata_json is None and grant.ip_address is None


def test_binding_and_archive_guard(app, workspace, admin_client):
    client, headers, challenge_id = workspace
    base = _path(challenge_id)
    preview = client.post(base + "/preview", headers=headers, json={"mode": "assist"}).json()
    send = _submission(preview)
    admin, admin_csrf = admin_client
    admin_headers = _headers(admin, admin_csrf)
    with app.state.session_factory() as db:
        other = Challenge(title="Second fixture", slug="second", created_by=uuid.UUID(headers["X-Expected-Actor"]))
        db.add(other)
        db.commit()
        other_path = _path(other.id)
    assert client.post(other_path + "/submit", headers=headers, json=send).status_code == 409
    assert admin.post(base + "/submit", headers=admin_headers, json=send).status_code == 409
    with TestClient(app) as second:
        csrf = login_and_get_csrf(second, "member", "MemberPass123!")
        second_headers = _headers(second, csrf)
        assert second.post(base + "/submit", headers=second_headers, json=send).status_code == 409
        changed_actor = {**headers, "X-Expected-Actor": admin_headers["X-Expected-Actor"]}
        assert client.post(base + "/submit", headers=changed_actor, json=send).status_code == 409
        with app.state.session_factory() as db:
            provider = db.scalars(select(AIProvider)).one()
            provider.base_url = "https://unused.invalid"
            db.commit()
        assert client.post(base + "/submit", headers=headers, json=send).status_code == 409
        with app.state.session_factory() as db:
            db.scalars(select(AIProvider)).one().base_url = None
            db.commit()
        response = client.post(base + "/submit", headers=headers, json=send)
        assert response.status_code == 200
        review = f"/proposals/{response.json()['id']}/review"
        body = {"approve": True}
        assert second.post(base + review, headers=second_headers, json=body).status_code == 404
        assert admin.post(base + review, headers=admin_headers, json=body).status_code == 404
        assert client.post(other_path + review, headers=headers, json=body).status_code == 404
    fresh = client.post(base + "/preview", headers=headers, json={"mode": "assist"}).json()
    with app.state.session_factory() as db:
        ch = db.get(Challenge, challenge_id)
        ch.status = "archived"
        ch.archived_at = utc_now()
        db.commit()
    for route, data in [("/preview", {"mode": "assist"}), ("/submit", _submission(fresh)), (review, body)]:
        assert client.post(base + route, headers=headers, json=data).status_code == 409


def test_invalid_bodies_hide_untrusted_fields(workspace):
    client, headers, challenge_id = workspace
    base = _path(challenge_id)
    preview = client.post(base + "/preview", headers=headers, json={"mode": "assist"}).json()
    send = _submission(preview)
    marker = "private_untrusted_field"
    for route, body in [
        ("/preview", {"mode": None}), ("/preview", {"mode": "explain", marker: "hidden"}),
        ("/submit", {**send, "confirmed": False}), ("/submit", {**send, "confirmed": 1}),
        ("/submit", {**send, "digest": None}), ("/submit", {**send, "token": marker}),
        ("/submit", {**send, marker: None}),
        (f"/proposals/{uuid.uuid4()}/review", {"approve": "false"}),
    ]:
        error = client.post(base + route, headers=headers, json=body)
        assert error.status_code == 422 and error.headers["cache-control"] == "no-store"
        assert error.json()["error"]["details"] is None and marker not in error.text
        assert preview["token"] not in error.text
    assert client.post(base + "/submit", headers=headers, json=send).status_code == 200


@pytest.mark.parametrize(("change", "expected"), [
    ("session", 401), ("account", 401), ("archived", 409), ("provider", 409), ("context", 409),
])
def test_rechecks_access_after_provider_returns(app, workspace, monkeypatch, change, expected):
    client, headers, challenge_id = workspace
    base = _path(challenge_id)
    preview = client.post(base + "/preview", headers=headers, json={"mode": "assist"}).json()

    def change_while_processing(*args):
        with app.state.session_factory() as db:
            consent = db.scalars(select(AIConsent)).one()
            assert consent.consumed_at is not None
            if change == "session":
                db.get(SessionRecord, consent.session_id).revoked_at = utc_now()
            elif change == "account":
                db.get(User, consent.user_id).is_active = False
            elif change == "archived":
                db.get(Challenge, challenge_id).status = "archived"
            elif change == "provider":
                db.get(AIProvider, consent.provider_id).is_enabled = False
            else:
                db.add(Finding(challenge_id=challenge_id, title="New observation"))
            db.commit()
        return "review_headers"

    monkeypatch.setattr(assistant.assistant_provider, "propose", change_while_processing)
    result = client.post(base + "/submit", headers=headers, json=_submission(preview))
    assert result.status_code == expected
    with app.state.session_factory() as db:
        assert db.scalars(select(AIConsent)).one().consumed_at is not None
        assert _count(db, AIMessage) == _count(db, AIProposal) == 0


def test_failed_proposal_write_rolls_back_message_and_preserves_consumption(app, workspace):
    client, headers, challenge_id = workspace
    base = _path(challenge_id)
    preview = client.post(base + "/preview", headers=headers, json={"mode": "assist"}).json()

    def fail_proposal_insert(conn, cursor, statement, parameters, context, executemany):
        if statement.lstrip().upper().startswith("INSERT INTO AI_PROPOSALS"):
            raise HTTPException(503, "Proposal storage unavailable")

    engine = app.state.engine
    event.listen(engine, "before_cursor_execute", fail_proposal_insert)
    try:
        response = client.post(base + "/submit", headers=headers, json=_submission(preview))
        assert response.status_code == 503
    finally:
        event.remove(engine, "before_cursor_execute", fail_proposal_insert)
    with app.state.session_factory() as db:
        assert db.scalars(select(AIConsent)).one().consumed_at is not None
        assert _count(db, AIMessage) == _count(db, AIProposal) == 0
    assert client.post(base + "/submit", headers=headers, json=_submission(preview)).status_code == 409


def test_prunes_expired_unconsumed_consents_at_quota_limit(app, workspace, monkeypatch):
    client, headers, challenge_id = workspace
    base = _path(challenge_id)
    monkeypatch.setattr(assistant, "MAX_USER_CONSENTS", 1)
    first = client.post(base + "/preview", headers=headers, json={"mode": "assist"})
    assert first.status_code == 200
    assert client.post(base + "/preview", headers=headers, json={"mode": "explain"}).status_code == 429
    # Expire the unconsumed preview; new preview for a different mode should prune it and succeed.
    with app.state.session_factory() as db:
        row = db.scalars(select(AIConsent)).one()
        row.expires_at = utc_now() - timedelta(seconds=1)
        db.commit()
    second = client.post(base + "/preview", headers=headers, json={"mode": "explain"})
    assert second.status_code == 200
    with app.state.session_factory() as db:
        assert _count(db, AIConsent) == _count(db, AIConversation) == 1
    # Consumed rows are never pruned even after their expiry passes.
    assert client.post(base + "/submit", headers=headers, json=_submission(second.json())).status_code == 200
    with app.state.session_factory() as db:
        row = db.scalars(select(AIConsent)).one()
        row.expires_at = utc_now() - timedelta(seconds=1)
        db.commit()
    assert client.post(base + "/preview", headers=headers, json={"mode": "assist"}).status_code == 429
