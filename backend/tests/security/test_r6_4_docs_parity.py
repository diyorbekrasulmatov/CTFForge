"""Phase 8 Wave R6 (Batch R6.4) regression tests for FINAL-AUDIT-10 documentation parity."""

from __future__ import annotations

from pathlib import Path


def test_r64_final_audit_10_security_md_writeup_and_export_parity() -> None:
    """FINAL-AUDIT-10: docs/SECURITY.md section 5 accurately cites writeups.content_markdown, POST .../report/export, and report.exported_with_flag."""
    repo_root = Path(__file__).resolve().parents[3]
    sec_md = (repo_root / "docs" / "SECURITY.md").read_text(encoding="utf-8")

    assert "writeups.content_markdown" in sec_md
    assert "POST /api/v1/challenges/{challenge_id}/report/export" in sec_md
    assert "report.exported_with_flag" in sec_md
    assert "writeups.markdown_body" not in sec_md
    assert "GET /api/v1/challenges/{challenge_id}/writeup/export" not in sec_md
    assert "writeup.exported" not in sec_md
