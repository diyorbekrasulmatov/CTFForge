"""Round-trip the assistant revision on a disposable fixture database."""

from pathlib import Path

import sqlalchemy as sa
from alembic import command
from alembic.config import Config
from sqlalchemy.orm import Session

import app.config
from app.db.models import AIConsent, AIConversation, AIMessage, AIProposal, AIProvider, Setting


def test_assistant_migration(test_settings, monkeypatch):
    monkeypatch.setattr(app.config, "get_settings", lambda: test_settings)
    cfg = Config(str(Path(__file__).resolve().parents[2] / "alembic.ini"))
    cfg.set_main_option("sqlalchemy.url", test_settings.database_url)
    engine = sa.create_engine(test_settings.database_url)
    assistant_models = [AIProvider, AIConversation, AIMessage, AIProposal, AIConsent]
    try:
        command.upgrade(cfg, "0007_offline_scopes")
        with Session(engine) as db:
            db.add(Setting(key="fixture_retention_check", value_json=True))
            db.commit()

        for attempt in range(2):
            command.upgrade(cfg, "0008_assistant")
            inspector = sa.inspect(engine)
            for model in assistant_models:
                table = model.__table__
                assert {c["name"]: c["nullable"] for c in inspector.get_columns(table.name)} == {
                    c.name: c.nullable for c in table.columns
                }
                assert {i["name"] for i in inspector.get_indexes(table.name)} == {
                    i.name for i in table.indexes
                }
                assert {
                    (f["constrained_columns"][0], f["referred_table"], f["options"].get("ondelete"))
                    for f in inspector.get_foreign_keys(table.name)
                } == {
                    (f.parent.name, f.column.table.name, f.ondelete) for f in table.foreign_keys
                }
            assert ["token_hash"] in [
                u["column_names"] for u in inspector.get_unique_constraints("ai_consent_log")
            ]
            with Session(engine) as db:
                assert db.scalar(sa.select(Setting.value_json).where(
                    Setting.key == "fixture_retention_check"
                )) is True
                provider = AIProvider(name="Migration fixture")
                db.add(provider)
                db.flush()
                assert provider.provider_type == "local_demo"
                assert not provider.is_enabled and provider.base_url is None
                assert provider.api_key_encrypted is None
            if attempt == 0:
                command.downgrade(cfg, "0007_offline_scopes")
                retained = set(sa.inspect(engine).get_table_names())
                assert {"users", "sessions", "settings", "scopes"} <= retained
                assert retained.isdisjoint(m.__tablename__ for m in assistant_models)
    finally:
        engine.dispose()
