"""The session may expire or be revoked while a challenge mutation waits for its lock."""

from __future__ import annotations

import secrets
from datetime import timedelta
from types import SimpleNamespace

import pytest
from fastapi import HTTPException, Response
from sqlalchemy import select

from app.api.v1 import challenges
from app.core.security import hash_session_token
from app.db.base import utc_now
from app.db.models import AuditLog, Challenge, ChallengeFile, SessionRecord, TimelineEvent, User
from app.deps import get_auth_context
from app.schemas.challenges import ChallengeUpdateRequest


@pytest.mark.parametrize("operation", ["update", "archive", "delete"])
@pytest.mark.parametrize("change", ["revoke", "expire", "transfer", "disable", "unchanged"])
def test_session_changes_while_waiting_for_quota(app, monkeypatch, operation, change):
    factory = app.state.session_factory
    settings = app.state.settings
    value = secrets.token_urlsafe(32)
    request = SimpleNamespace(
        app=app, client=None, state=SimpleNamespace(), cookies={settings.session_cookie_name: value},
    )
    with factory() as setup:
        member = setup.scalar(select(User).where(User.role == "member"))
        admin_id = setup.scalar(select(User.id).where(User.role == "admin"))
        session = SessionRecord(
            user_id=member.id, token_hash=hash_session_token(value), csrf_salt=secrets.token_hex(16),
            expires_at=utc_now() + timedelta(hours=1),
        )
        challenge = Challenge(title="initial", slug="initial", created_by=member.id)
        setup.add_all([challenge, session])
        setup.flush()
        sample = ChallengeFile(
            challenge_id=challenge.id, original_filename="sample.txt", size_bytes=1,
            md5="a" * 32, sha1="b" * 40, sha256="c" * 64, detected_mime="text/plain",
            storage_relpath="cc/" + "c" * 64,
        )
        setup.add(sample)
        setup.commit()

    original_lock = challenges._get_challenge_upload_lock

    def intervene(cid):
        with factory() as writer:
            if change == "expire":
                writer.get(SessionRecord, session.id).expires_at = utc_now() - timedelta(seconds=1)
            elif change == "revoke":
                writer.get(SessionRecord, session.id).revoked_at = utc_now()
            elif change == "transfer":
                writer.get(Challenge, challenge.id).created_by = admin_id
            elif change == "disable":
                writer.get(User, member.id).is_active = False
            writer.commit()
        return original_lock(cid)

    monkeypatch.setattr(challenges, "_get_challenge_upload_lock", intervene)
    with factory() as reader:
        actor = get_auth_context(request, reader, settings).user

        def mutate():
            if operation == "update":
                challenges.update_challenge(
                    challenge.id, ChallengeUpdateRequest(title="modified"), request, actor, reader,
                )
            elif operation == "archive":
                challenges.archive_challenge(challenge.id, request, actor, reader)
            else:
                challenges.delete_challenge_file(
                    challenge.id, sample.id, request, Response(), actor, reader, settings,
                )

        if change == "unchanged":
            mutate()
        else:
            with pytest.raises(HTTPException) as error:
                mutate()
            assert error.value.status_code == (403 if change == "transfer" else 401)
        # Never reopen a stale read snapshot to obtain the detached user's id.
        if operation == "delete":
            assert not reader.in_transaction()

    with factory() as check:
        saved = check.get(Challenge, challenge.id)
        allowed = change == "unchanged"
        assert saved.title == ("modified" if allowed and operation == "update" else "initial")
        assert saved.status == ("archived" if allowed and operation == "archive" else "new")
        assert (check.get(ChallengeFile, sample.id) is None) == (allowed and operation == "delete")
        if not allowed:
            assert check.scalar(select(AuditLog.id)) is None
            assert check.scalar(select(TimelineEvent.id)) is None

def test_challenge_writer_rejects_dirty_session_without_losing_work(app):
    from app.api.v1.write_access import authorize_challenge_write

    with app.state.session_factory() as db:
        pending = Challenge(title="unsaved", slug="unsaved")
        db.add(pending)
        with pytest.raises(RuntimeError, match="fresh writer"):
            authorize_challenge_write(None, db, pending.id, pending.created_by)
        assert pending in db.new


def test_rule_change_during_manual_analysis_discards_precomputed_result(app, monkeypatch):
    from app.api.v1 import analysis
    from app.core.logging import clear_custom_flag_regexes
    from app.db.models import AnalysisRun

    settings = app.state.settings
    factory = app.state.session_factory
    value = secrets.token_urlsafe(32)
    request = SimpleNamespace(
        app=app, client=None, state=SimpleNamespace(), cookies={settings.session_cookie_name: value},
    )
    with factory() as setup:
        member = setup.scalar(select(User).where(User.role == "member"))
        challenge = Challenge(title="rule change", slug="rule-change", created_by=member.id)
        setup.add_all([challenge, SessionRecord(
            user_id=member.id, token_hash=hash_session_token(value),
            csrf_salt=secrets.token_hex(16), expires_at=utc_now() + timedelta(hours=1),
        )])
        setup.flush()
        sample = ChallengeFile(
            challenge_id=challenge.id, original_filename="sample.txt", size_bytes=1,
            md5="a" * 32, sha1="b" * 40, sha256="c" * 64, detected_mime="text/plain",
            storage_relpath="unused",
        )
        setup.add(sample)
        setup.commit()

    def change_rule(*args, **kwargs):
        with factory() as writer:
            writer.get(Challenge, challenge.id).flag_format_regex = r"CODE_[0-9]{4}"
            writer.commit()
        return {}

    monkeypatch.setattr(analysis, "resolve_blob_path", lambda root, _: root)
    monkeypatch.setattr(analysis.analyzer_service, "analyze_file_blob", change_rule)
    try:
        with factory() as reader:
            actor = get_auth_context(request, reader, settings).user
            with pytest.raises(HTTPException) as error:
                analysis.trigger_analysis(
                    request, challenge.id, sample.id, actor, reader, settings, app.state.vault_cipher,
                )
            assert error.value.status_code == 409
            assert not reader.in_transaction()
        with factory() as check:
            assert check.scalar(select(AnalysisRun.id)) is None
            assert check.scalar(select(TimelineEvent.id)) is None
    finally:
        clear_custom_flag_regexes()
