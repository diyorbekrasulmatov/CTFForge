"""Reauthorize a cancel request even when the worker wins the terminal update."""

import secrets
from datetime import timedelta
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from sqlalchemy import event, select

from app.api.v1.jobs import cancel_job
from app.core.security import hash_session_token
from app.db.base import utc_now
from app.db.models import AuditLog, Challenge, Job, SessionRecord, User
from app.deps import get_auth_context


@pytest.mark.parametrize("finished", [True, False])
@pytest.mark.parametrize("change", ["switch", "revoke", "transfer", "move", "commit_error", "unchanged"])
def test_cancel_rechecks_same_actor_and_challenge(app, finished, change):
    factory = app.state.session_factory
    settings = app.state.settings
    value = secrets.token_urlsafe(32)
    request = SimpleNamespace(
        app=app, client=None, state=SimpleNamespace(), cookies={settings.session_cookie_name: value},
    )
    with factory.begin() as db:
        uid = db.scalar(select(User.id).where(User.role == "member"))
        other = db.scalar(select(User.id).where(User.role == "admin"))
        login = SessionRecord(user_id=uid, token_hash=hash_session_token(value),
                              csrf_salt=secrets.token_hex(16), expires_at=utc_now() + timedelta(hours=1))
        ch = Challenge(title="sample", slug="sample", created_by=uid)
        db.add_all([ch, login])
        db.flush()
        job = Job(challenge_id=ch.id, created_by=uid, tool_id="file", status="running")
        db.add(job)
        db.flush()
        jid, cid, sid = job.id, ch.id, login.id

    def intervene(_reader):
        with factory.begin() as writer:
            if finished:
                writer.get(Job, jid).status = "succeeded"
            if change == "switch":
                writer.get(SessionRecord, sid).user_id = other
            elif change == "revoke":
                writer.get(SessionRecord, sid).revoked_at = utc_now()
            elif change == "transfer":
                writer.get(Challenge, cid).created_by = other
            elif change == "move":
                target = Challenge(title="target", slug="target", created_by=other)
                writer.add(target)
                writer.flush()
                writer.get(Job, jid).challenge_id = target.id

    backend = app.state.job_backend

    def fail_commit(_session):
        raise RuntimeError("Injected commit failure")

    with factory() as reader:
        actor = get_auth_context(request, reader, settings).user
        event.listen(reader, "after_rollback", intervene, once=True)
        if change == "commit_error":
            event.listen(reader, "before_commit", fail_commit, once=True)
            with pytest.raises(RuntimeError, match="Injected commit failure"):
                cancel_job(jid, request, actor, reader, backend)
        elif change == "unchanged":
            result = cancel_job(jid, request, actor, reader, backend)
            assert result.status == ("succeeded" if finished else "cancelled")
        else:
            with pytest.raises(HTTPException) as exc:
                cancel_job(jid, request, actor, reader, backend)
            assert exc.value.status_code == {"transfer": 403, "move": 404}.get(change, 401)

    cancelled = change == "unchanged" and not finished
    assert list(backend._cancel_flags) == ([str(jid)] if cancelled else [])
    if cancelled:
        assert backend._cancel_flags[str(jid)].is_set()
    with factory() as check:
        assert check.get(Job, jid).status == ("succeeded" if finished else "cancelled" if cancelled else "running")
        assert check.scalars(select(AuditLog.actor_user_id)).all() == ([uid] if cancelled else [])
