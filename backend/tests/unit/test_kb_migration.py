"""Verify migration 0009_kb_and_scripts upgrade/downgrade/upgrade on a disposable DB."""

from __future__ import annotations

from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect


def test_migration_0009_kb_and_scripts_roundtrip(tmp_path: Path, monkeypatch) -> None:
    db_file = tmp_path / "kb_mig.db"
    db_url = f"sqlite:///{db_file}"
    monkeypatch.setenv("CTFFORGE_DATABASE_URL", db_url)

    backend_dir = Path(__file__).resolve().parents[2]
    cfg = Config(str(backend_dir / "alembic.ini"))
    cfg.set_main_option("script_location", str(backend_dir / "migrations"))
    cfg.set_main_option("sqlalchemy.url", db_url)

    command.upgrade(cfg, "head")
    eng = create_engine(db_url)
    try:
        tables = set(inspect(eng).get_table_names())
        assert {"techniques", "challenge_techniques", "saved_commands", "scripts"} <= tables
    finally:
        eng.dispose()

    command.downgrade(cfg, "0008_assistant")
    eng = create_engine(db_url)
    try:
        tables = set(inspect(eng).get_table_names())
        assert not ({"techniques", "challenge_techniques", "saved_commands", "scripts"} & tables)
        assert "ai_consent_log" in tables
    finally:
        eng.dispose()

    command.upgrade(cfg, "head")
    eng = create_engine(db_url)
    try:
        tables = set(inspect(eng).get_table_names())
        assert {"techniques", "challenge_techniques", "saved_commands", "scripts"} <= tables
    finally:
        eng.dispose()
