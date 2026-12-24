"""AI usage in exports is scoped to a challenge and discloses only authorization."""

from alembic import command
from alembic.config import Config
from pathlib import Path

from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

import app.config
from app.core.crypto import VaultCipher
from app.db.base import utc_now
from app.db.models import AIConsent, AIConversation, AIProvider, Challenge, User
from app.reports.generator import build_challenge_markdown


def test_report_distinguishes_preview_from_authorized_request(app):
    with app.state.session_factory() as db:
        user = db.scalar(select(User).where(User.role == "admin"))
        primary = Challenge(title="Primary", slug="primary")
        other = Challenge(title="Other", slug="other")
        marker = "private-assistant-fixture"
        provider = AIProvider(name=marker)
        db.add_all([primary, other, provider])
        db.flush()
        conversations = [
            AIConversation(challenge_id=ch.id, user_id=user.id, provider_id=provider.id, title=marker)
            for ch in (primary, other)
        ]
        db.add_all(conversations)
        db.flush()
        now = utc_now()
        consents = [
            AIConsent(conversation_id=conv.id, provider_id=provider.id, user_id=user.id,
                      manifest_json={"fixture": marker}, payload_sha256="a" * 64,
                      token_hash=digit * 64, expires_at=now, consumed_at=consumed)
            for conv, digit, consumed in zip(conversations, "12", [None, now], strict=True)
        ]
        db.add_all(consents)
        db.flush()

        for expected in (False, True):
            for include in (False, True):
                md = build_challenge_markdown(db, challenge=primary, cipher=app.state.vault_cipher,
                                              include_flag=include)
                assert ("An assistant request was authorized for this challenge." in md) == expected
                assert ("No authorized assistant request recorded for this challenge." in md) != expected
                for sensitive in (marker, str(conversations[0].id), consents[0].token_hash,
                                  consents[0].payload_sha256):
                    assert sensitive not in md
            consents[0].consumed_at = now
            db.flush()


def test_pre_assistant_database_can_still_export(test_settings, monkeypatch):
    monkeypatch.setattr(app.config, "get_settings", lambda: test_settings)
    cfg = Config(str(Path(__file__).resolve().parents[2] / "alembic.ini"))
    cfg.set_main_option("sqlalchemy.url", test_settings.database_url)
    command.upgrade(cfg, "0007_offline_scopes")
    engine = create_engine(test_settings.database_url)
    try:
        with Session(engine) as db:
            challenge = Challenge(title="Older challenge", slug="older-challenge")
            db.add(challenge)
            db.flush()
            cipher = VaultCipher(test_settings.encryption_keys, test_settings.secret_key)
            md = build_challenge_markdown(db, challenge=challenge, cipher=cipher)
            assert "Assistant usage records are unavailable in this database revision." in md
    finally:
        engine.dispose()
