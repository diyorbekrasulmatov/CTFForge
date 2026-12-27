"""Release metadata stays consistent, and browser checks explain missing prerequisites."""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

import pytest

from app.config import Settings
from app.main import create_app

ROOT = Path(__file__).resolve().parents[3]


def test_every_version_field_matches_the_changelog(test_settings: Settings) -> None:
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    latest = re.search(r"^## \[(\d+\.\d+\.\d+)\]", changelog, re.MULTILINE)
    assert latest is not None
    lock = json.loads((ROOT / "frontend" / "package-lock.json").read_text(encoding="utf-8"))
    versions = {
        "pyproject.toml": tomllib.loads((ROOT / "backend/pyproject.toml").read_text(encoding="utf-8"))["project"]["version"],
        "package.json": json.loads((ROOT / "frontend/package.json").read_text(encoding="utf-8"))["version"],
        "package-lock.json": lock["version"],
        "package-lock.json root package": lock["packages"][""]["version"],
        "API": create_app(test_settings).version,
    }
    assert versions == dict.fromkeys(versions, latest.group(1))


@pytest.fixture()
def browser_support(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.syspath_prepend(str(ROOT / "scripts"))
    import browser_support

    return browser_support


def test_browser_checks_name_the_fix_for_each_missing_prerequisite(
    browser_support, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(browser_support, "find_spec", lambda _name: None)
    with pytest.raises(SystemExit, match="make browser-deps"):
        browser_support.find_browser()

    monkeypatch.setattr(browser_support, "find_spec", lambda _name: object())
    monkeypatch.setenv("CTFFORGE_CHROME", str(tmp_path / "missing"))
    with pytest.raises(SystemExit, match="CTFFORGE_CHROME"):
        browser_support.find_browser()

    browser = tmp_path / "browser"
    browser.write_text("#!/bin/sh\n", encoding="utf-8")
    browser.chmod(0o755)
    monkeypatch.setenv("CTFFORGE_CHROME", str(browser))
    monkeypatch.setenv("CTFFORGE_CHROMEDRIVER", str(tmp_path / "missing"))
    with pytest.raises(SystemExit, match="chromium-driver"):
        browser_support.find_browser()
    monkeypatch.setenv("CTFFORGE_CHROMEDRIVER", str(browser))
    assert browser_support.find_browser() == (str(browser), str(browser))


def test_no_browser_script_writes_to_the_published_screenshots_by_default() -> None:
    for name in ("verify_browser.py", "verify_multi_interface.py", "verify_workflow.py", "verify_browsers.sh"):
        source = (ROOT / "scripts" / name).read_text(encoding="utf-8")
        assert 'default=ROOT / "docs' not in source, name
