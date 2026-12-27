"""Every ignored advisory must stay documented and unreachable."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]


def test_ignored_advisories_match_the_documented_exception() -> None:
    workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    documented = (ROOT / "docs" / "TESTING.md").read_text(encoding="utf-8")
    ignored = re.findall(r"--ignore-vuln[ =](\S+)", workflow)
    assert ignored == ["CVE-2026-137940"]
    assert all(advisory in documented for advisory in ignored)


def test_application_code_never_uses_pillow_imagemath() -> None:
    """The Pillow exception is only valid while ImageMath is unused."""
    sources = [
        path for folder in ("app", "engines", "runner", "worker") for path in (ROOT / "backend" / folder).rglob("*.py")
    ]
    assert len(sources) > 50
    assert [str(path.relative_to(ROOT)) for path in sources if "ImageMath" in path.read_text(encoding="utf-8")] == []
