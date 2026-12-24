"""A second writer changes access after publication but before automatic analysis."""

import asyncio
import secrets
from datetime import timedelta
from tempfile import SpooledTemporaryFile
from types import SimpleNamespace

import pytest
from fastapi import HTTPException, UploadFile
from sqlalchemy import select

from app.api.v1 import challenges
from app.core.logging import clear_custom_flag_regexes
from app.core.security import hash_session_token
from app.db.base import utc_now
from app.db.models import AnalysisRun, AuditLog, Challenge, ChallengeFile, Flag, SessionRecord, TimelineEvent, User
from app.deps import get_auth_context
from app.services import forensics
from engines.file_analyzer import analyze_file_blob


@pytest.mark.parametrize("operation", ["upload", "promote"])
@pytest.mark.parametrize("change,expected", [
    ("revoke", 401), ("expire", 401), ("transfer", 403), ("demote", 403),
    ("rule", 409), ("unchanged", 201),
])
def test_eager_analysis_rechecks_committed_context(app, monkeypatch, operation, change, expected):
    factory = app.state.session_factory
    settings = app.state.settings
    storage = settings.storage_dir
    storage.mkdir(exist_ok=True, parents=True)
    (storage / "parent").write_bytes(b"p")
    value = secrets.token_urlsafe(32)
    request = SimpleNamespace(
        app=app, state=SimpleNamespace(), client=None, cookies={settings.session_cookie_name: value},
    )
    with factory() as db:
        owner = db.scalar(select(User).where(User.role == "member"))
        admin = db.scalar(select(User).where(User.role == "admin"))
        actor = admin if change == "demote" else owner
        login = SessionRecord(user_id=actor.id, token_hash=hash_session_token(value),
                              csrf_salt=secrets.token_hex(16), expires_at=utc_now() + timedelta(hours=1))
        ch = Challenge(title="eager", slug="eager", created_by=owner.id)
        db.add_all([login, ch])
        db.flush()
        source = ChallengeFile(
            challenge_id=ch.id, original_filename="parent.bin", sha256="a"*64, md5="a"*32,
            sha1="a"*40, size_bytes=1, detected_mime="text/plain", storage_relpath="parent",
        )
        db.add(source)
        db.commit()

    attempts = []

    def analyze(*args, **kwargs):
        kwargs["run_external_tools"] = False
        report = analyze_file_blob(*args, **kwargs)
        report["strings"]["iocs"]["flag_candidates"] = ["synthetic"]
        with factory() as writer:
            attempts.append(writer.scalar(select(ChallengeFile.id).where(ChallengeFile.id != source.id)))
            if change == "revoke":
                writer.get(SessionRecord, login.id).revoked_at = utc_now()
            elif change == "expire":
                writer.get(SessionRecord, login.id).expires_at = utc_now() - timedelta(seconds=1)
            elif change == "transfer":
                writer.get(Challenge, ch.id).created_by = admin.id
            elif change == "demote":
                writer.get(User, actor.id).role = "member"
            elif change == "rule":
                writer.get(Challenge, ch.id).flag_format_regex = r"CASE_[0-9]{3}"
            writer.commit()
        return report

    async def inline(fn, *args, **kwargs):
        return fn(*args, **kwargs)

    monkeypatch.setattr(challenges, "run_in_threadpool", inline)
    monkeypatch.setattr(challenges, "analyze_file_blob", analyze)
    monkeypatch.setattr(forensics, "analyze_file_blob", analyze)
    status = 201
    try:
        if operation == "upload":
            with factory() as reader, SpooledTemporaryFile() as stream:
                stream.write(b"abc")
                stream.seek(0)
                user = get_auth_context(request, reader, settings).user
                asyncio.run(challenges.upload_challenge_file(
                    ch.id, request, UploadFile(stream, filename="sample.txt"),
                    user, reader, settings, app.state.vault_cipher,
                ))
        else:
            target = forensics.resolve_forensics_target(
                request, challenge_id=ch.id, file_id=source.id, require_unarchived_for_mutation=True,
            )
            child = forensics.PendingChildBlob(
                archive_entry="sample.txt", sanitized_filename="sample.txt", scrubbed_bytes=b"x",
                sha256="b"*64, md5="a"*32, sha1="a"*40, detected_mime="text/plain",
                magic_description="text", redacted_flag_spans=0,
            )
            forensics.promote_scrubbed_children_to_challenge(
                request, target=target, children=[child], action="forensics.test", summary_prefix="test",
            )
    except HTTPException as exc:
        status = exc.status_code
    finally:
        clear_custom_flag_regexes()

    with factory() as db:
        added = db.scalars(select(ChallengeFile).where(ChallengeFile.id != source.id)).one()
        assert attempts == [added.id]
        assert (storage / added.storage_relpath).is_file()
        assert db.scalar(select(AuditLog.id)) is not None
        assert (db.scalar(select(AnalysisRun.id)) is not None) == (expected == 201)
        assert (db.scalar(select(Flag.id)) is not None) == (expected == 201)
        completed = select(TimelineEvent.id).where(TimelineEvent.event_type == "analysis.completed")
        assert (db.scalar(completed) is not None) == (expected == 201)
    assert status == expected
