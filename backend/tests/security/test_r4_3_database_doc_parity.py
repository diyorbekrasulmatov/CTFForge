"""Phase 8 Batch R4.3 regression test: docs/DATABASE.md parity with SQLAlchemy models (QA-K-05)."""

from __future__ import annotations

from pathlib import Path
import re

from app.db.models import Writeup


def test_r43_qa_k_05_database_md_writeups_columns_parity() -> None:
    """Every SQLAlchemy column on `Writeup` (including `lessons_learned`) is documented in docs/DATABASE.md."""
    repo_root = Path(__file__).resolve().parents[3]
    db_doc = (repo_root / "docs" / "DATABASE.md").read_text(encoding="utf-8")

    writeup_line = next(
        (line for line in db_doc.splitlines() if line.startswith("- **`writeups`**:")),
        None,
    )
    assert writeup_line is not None, "Expected `writeups` entry in docs/DATABASE.md"

    documented_tokens = re.findall(r"`([^`]+)`", writeup_line)
    documented_col_names = {
        tok.split(" ", 1)[0].strip() for tok in documented_tokens if tok != "writeups"
    }

    model_col_names = {col.name for col in Writeup.__table__.columns}
    missing = model_col_names - documented_col_names
    assert not missing, f"Columns missing from docs/DATABASE.md writeups schema list: {sorted(missing)}"
    assert "lessons_learned" in documented_col_names
