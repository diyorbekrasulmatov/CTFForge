"""An audited disclosure must still be authorized when its writer starts."""

from __future__ import annotations

import secrets
from datetime import timedelta
from types import SimpleNamespace

import pytest
from fastapi import HTTPException, Response
from sqlalchemy import event, select

from app.api.v1 import challenges, crypto, jobs
from app.core.logging import clear_custom_flag_regexes
from app.core.security import hash_session_token
from app.db.base import utc_now
from app.db.models import (
    AuditLog, Challenge, ChallengeFile, Flag, Job, JobArtifact, SessionRecord, TimelineEvent, User,
)
from app.deps import get_auth_context


@pytest.mark.parametrize("route", ["reveal", "download", "load", "artifact"])
@pytest.mark.parametrize(("change", "expected"), [
    ("revoke", 401), ("expire", 401), ("disable", 401), ("switch_actor", 401),
    ("transfer", 403), ("demote", 403), ("remove", 404), ("replace", 409),
    ("rule", 200), ("unchanged", 200),
])
def test_audited_read_rechecks_after_snapshot(app, route, change, expected):
    factory = app.state.session_factory
    settings = app.state.settings
    cipher = app.state.vault_cipher
    value = secrets.token_urlsafe(32)
    request = SimpleNamespace(
        app=app, client=None, state=SimpleNamespace(), cookies={settings.session_cookie_name: value},
    )
    settings.storage_dir.mkdir(parents=True, exist_ok=True)
    (settings.storage_dir / "sample").write_bytes(b"data")
    label = "label_" + secrets.token_hex(4)
    with factory() as setup:
        member_id = setup.scalar(select(User.id).where(User.role == "member"))
        admin_id = setup.scalar(select(User.id).where(User.role == "admin"))
        session = SessionRecord(
            user_id=admin_id if change == "demote" else member_id,
            token_hash=hash_session_token(value), csrf_salt=secrets.token_hex(16),
            expires_at=utc_now() + timedelta(hours=1),
        )
        challenge = Challenge(title="test", slug="test", created_by=member_id)
        setup.add_all([challenge, session])
        setup.flush()
        cid = challenge.id
        if route == "reveal":
            raw = secrets.token_hex(8)
            resource = Flag(
                challenge_id=cid, value_encrypted=cipher.encrypt(raw),
                value_hmac=cipher.compute_hmac(raw), value_masked=label,
            )
        elif route == "artifact":
            job = Job(challenge_id=cid, tool_id="file", status="succeeded")
            setup.add(job)
            setup.flush()
            resource = JobArtifact(
                job_id=job.id, challenge_id=cid, artifact_type="report", name=label,
                storage_relpath="sample", size_bytes=4, sha256="c" * 64,
            )
        else:
            resource = ChallengeFile(
                challenge_id=cid, original_filename=label, storage_relpath="sample", size_bytes=4,
                md5="a" * 32, sha1="b" * 40, sha256="c" * 64, detected_mime="text/plain",
            )
        setup.add(resource)
        setup.commit()

    statements = []

    def trace(_conn, _cursor, statement, *_args):
        statements.append(statement.lstrip().split()[0].upper())

    def intervene(_reader):
        # Commit in a separate session exactly between the read and the audit.
        with factory() as writer:
            if change == "revoke":
                writer.get(SessionRecord, session.id).revoked_at = utc_now()
            elif change == "expire":
                writer.get(SessionRecord, session.id).expires_at = utc_now() - timedelta(seconds=1)
            elif change == "disable":
                writer.get(User, member_id).is_active = False
            elif change == "switch_actor":
                writer.get(SessionRecord, session.id).user_id = admin_id
            elif change == "transfer":
                writer.get(Challenge, cid).created_by = admin_id
            elif change == "demote":
                writer.get(User, admin_id).role = "member"
            elif change == "remove":
                writer.delete(writer.get(type(resource), resource.id))
            elif change == "replace":
                if route == "reveal":
                    writer.get(Flag, resource.id).value_encrypted = cipher.encrypt(secrets.token_hex(8))
                else:
                    writer.get(type(resource), resource.id).storage_relpath = "different"
            elif change == "rule":
                current = writer.get(Challenge, cid)
                current.flag_format_regex = r"label_[a-f0-9]{8}"
                current.status = "archived"
                if route == "reveal":
                    writer.get(Flag, resource.id).status = "confirmed"
            writer.commit()
        event.listen(app.state.engine, "before_cursor_execute", trace)

    try:
        with factory() as reader:
            actor = get_auth_context(request, reader, settings).user
            event.listen(reader, "after_rollback", intervene, once=True)

            def invoke():
                if route == "reveal":
                    return challenges.reveal_flag(
                        cid, resource.id, request, Response(), actor, reader, cipher,
                    )
                if route == "load":
                    return crypto.load_challenge_file_into_crypto_lab(
                        cid, resource.id, request, Response(), actor, reader, settings,
                    )
                if route == "download":
                    return challenges.download_challenge_file(
                        cid, resource.id, request, actor, reader, settings,
                    )
                return jobs.download_job_artifact(job.id, resource.id, request, actor, reader, settings)

            if expected == 200:
                result = invoke()
            else:
                with pytest.raises(HTTPException) as exc:
                    invoke()
                assert exc.value.status_code == expected
            assert not reader.in_transaction()
            assert statements[0] in {"UPDATE", "INSERT"}
    finally:
        if event.contains(app.state.engine, "before_cursor_execute", trace):
            event.remove(app.state.engine, "before_cursor_execute", trace)
        clear_custom_flag_regexes()

    with factory() as check:
        audits = check.scalars(select(AuditLog)).all()
        events = check.scalars(select(TimelineEvent)).all()
        if expected != 200:
            assert not audits and not events
            return
        assert len(audits) == 1 and audits[0].actor_user_id == member_id
        assert audits[0].target_id == str(resource.id)
        if route == "reveal":
            assert len(events) == 1
            assert result.status == ("confirmed" if change == "rule" else "candidate")
            assert events[0].details_json["status"] == result.status
            display = events[0].summary
        elif route == "load":
            assert result["utf8_text"] == "data"
            display = result["filename"]
            assert audits[0].metadata_json["filename"] == display
        else:
            display = result.headers["Content-Disposition"]
            assert result.headers["Cache-Control"] == "no-store"
        assert (label in display) == (change == "unchanged")
