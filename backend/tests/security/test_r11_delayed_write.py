"""Recheck the actor and redaction policy after staging but before blob publication."""

import asyncio
import io
import secrets
from datetime import timedelta
from types import SimpleNamespace

import pytest
from fastapi import HTTPException, UploadFile
from sqlalchemy import select

from app.api.v1 import challenges
from app.core.logging import clear_custom_flag_regexes
from app.core.security import hash_session_token
from app.db.base import utc_now
from app.db.models import AuditLog, Challenge, ChallengeFile, Flag, SessionRecord, TimelineEvent, User
from app.deps import get_auth_context
from app.services import forensics


@pytest.mark.parametrize("operation", ["upload", "promote"])
@pytest.mark.parametrize("change,expected", [
    ("revoke", 401), ("disable", 401), ("transfer", 403), ("demote", 403),
    ("switch_actor", 401), ("rule", 409), ("archive", 409), ("unchanged", 201),
])
def test_delayed_blob_publication(app, monkeypatch, operation, change, expected):
    factory = app.state.session_factory
    settings = app.state.settings
    storage = settings.storage_dir
    storage.mkdir(exist_ok=True, parents=True)
    (storage / "parent").write_bytes(b"p")
    value = secrets.token_urlsafe(32)
    request = SimpleNamespace(
        app=app, client=None, state=SimpleNamespace(), cookies={settings.session_cookie_name: value},
    )
    with factory() as setup:
        owner = setup.scalar(select(User).where(User.role == "member"))
        admin = setup.scalar(select(User).where(User.role == "admin"))
        actor = admin if change == "demote" else owner
        session = SessionRecord(user_id=actor.id, token_hash=hash_session_token(value),
                                csrf_salt=secrets.token_hex(16), expires_at=utc_now() + timedelta(hours=1))
        challenge = Challenge(title="sample", slug="sample", created_by=owner.id)
        setup.add_all([session, challenge])
        setup.flush()
        source = ChallengeFile(
            challenge_id=challenge.id, original_filename="parent.bin", sha256="a"*64,
            md5="a"*32, sha1="a"*40, size_bytes=1, detected_mime="text/plain", storage_relpath="parent",
        )
        setup.add(source)
        setup.commit()

    def intervene():
        with factory() as writer:
            if change == "revoke":
                writer.get(SessionRecord, session.id).revoked_at = utc_now()
            elif change == "switch_actor":
                writer.get(SessionRecord, session.id).user_id = admin.id
            elif change == "disable":
                writer.get(User, actor.id).is_active = False
            elif change == "transfer":
                writer.get(Challenge, challenge.id).created_by = admin.id
            elif change == "demote":
                writer.get(User, actor.id).role = "member"
            elif change == "rule":
                writer.get(Challenge, challenge.id).flag_format_regex = r"CODE_[0-9]{4}"
            elif change == "archive":
                writer.get(Challenge, challenge.id).status = "archived"
            writer.commit()

    async def inline(fn, *args, **kwargs):
        if fn is challenges._commit_upload_with_quota:
            intervene()
        if fn is challenges.analyze_file_blob:
            raise ValueError("No eager analysis in this fixture")
        return fn(*args, **kwargs)

    monkeypatch.setattr(challenges, "run_in_threadpool", inline)
    monkeypatch.setattr(forensics, "CHILD_ANALYSIS_MAX_CHILDREN", 0)
    if expected != 201:
        def unexpected_publish(*args, **kwargs):
            pytest.fail("Blob publication started with stale authorization or policy")
        monkeypatch.setattr(challenges, "publish_staged_blob_locked", unexpected_publish)
        monkeypatch.setattr(forensics, "publish_staged_blob_locked", unexpected_publish)

    try:
        if operation == "upload":
            with factory() as reader:
                user = get_auth_context(request, reader, settings).user
                asyncio.run(challenges.upload_challenge_file(
                    challenge.id, request, UploadFile(io.BytesIO(b"abc"), filename="upload.txt"),
                    user, reader, settings, app.state.vault_cipher,
                ))
        else:
            target = forensics.resolve_forensics_target(
                request, challenge_id=challenge.id, file_id=source.id, require_unarchived_for_mutation=True,
            )
            intervene()
            child = forensics.PendingChildBlob(
                archive_entry="sample.txt", sanitized_filename="sample.txt", scrubbed_bytes=b"x",
                sha256="b"*64, md5="a"*32, sha1="a"*40, detected_mime="text/plain",
                magic_description="text", redacted_flag_spans=0,
            )
            forensics.promote_scrubbed_children_to_challenge(
                request, target=target, children=[child], action="forensics.test",
                summary_prefix="test", raw_flag_candidates=["synthetic"],
            )
    except HTTPException as exc:
        assert exc.status_code == expected
    else:
        assert expected == 201
    finally:
        clear_custom_flag_regexes()

    assert not list(storage.rglob("*.part"))
    with factory() as db:
        added = db.scalars(select(ChallengeFile).where(ChallengeFile.id != source.id)).all()
        if expected == 201:
            assert len(added) == 1 and added[0].uploaded_by == actor.id
            assert (storage / added[0].storage_relpath).is_file()
        else:
            assert not added
            assert db.scalar(select(Flag.id)) is None
            assert db.scalar(select(TimelineEvent.id)) is None
            assert db.scalar(select(AuditLog.id)) is None
            assert db.get(Challenge, challenge.id).status == ("archived" if change == "archive" else "new")
