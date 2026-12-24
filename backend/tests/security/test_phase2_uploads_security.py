"""Security tests for Phase 2: path traversal, symlinks, size limits, MIME spoofing."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.uploads.storage import resolve_blob_path, sanitize_filename


def test_filename_sanitization_strips_traversal_and_null_bytes() -> None:
    assert sanitize_filename("../../etc/passwd") == "passwd"
    assert sanitize_filename("..\\..\\windows\\system32\\cmd.exe") == "cmd.exe"
    assert sanitize_filename("evil\x00.png") == "evil.png"
    assert sanitize_filename("....") == "uploaded.bin"
    assert sanitize_filename("") == "uploaded.bin"


def test_resolve_blob_path_rejects_traversal_and_symlinks(tmp_path: Path) -> None:
    storage = tmp_path / "blobs"
    storage.mkdir()
    secret_outside = tmp_path / "outside.txt"
    secret_outside.write_text("secret", encoding="utf-8")

    with pytest.raises(ValueError):
        resolve_blob_path(storage, "../outside.txt")

    with pytest.raises(ValueError):
        resolve_blob_path(storage, "/etc/passwd")

    link_dir = storage / "ab"
    link_dir.mkdir()
    symlink_blob = link_dir / "ab1234"
    symlink_blob.symlink_to(secret_outside)

    with pytest.raises(ValueError, match="Symlinks"):
        resolve_blob_path(storage, "ab/ab1234")


def test_upload_traversal_and_mime_spoofing(
    member_client: tuple[TestClient, str],
) -> None:
    cli, csrf = member_client
    ch_id = cli.post(
        "/api/v1/challenges",
        json={"title": "UploadSec", "category": "misc"},
        headers={"X-CSRF-Token": csrf},
    ).json()["id"]

    # Client claims image/png, actual content is plain ASCII script text, filename tries traversal
    up = cli.post(
        f"/api/v1/challenges/{ch_id}/files",
        files={"file": ("../../etc/cron.d/pwn\x00.png", b"#!/bin/sh\necho hello\n", "image/png")},
        headers={"X-CSRF-Token": csrf},
    )
    assert up.status_code == 201, up.text
    meta = up.json()
    assert "/" not in meta["original_filename"]
    assert ".." not in meta["original_filename"]
    assert "\x00" not in meta["original_filename"]
    # libmagic identifies actual text/script rather than trusting image/png
    assert meta["detected_mime"] != "image/png"


def test_upload_oversized_file_and_challenge_quota_rejected(
    app,
    member_client: tuple[TestClient, str],
) -> None:
    cli, csrf = member_client
    ch_id = cli.post(
        "/api/v1/challenges",
        json={"title": "QuotaTest", "category": "misc"},
        headers={"X-CSRF-Token": csrf},
    ).json()["id"]

    # Temporarily tighten limits on test app settings to exercise streaming 413 without allocating 200 MB
    app.state.settings.max_file_size_bytes = 1024
    app.state.settings.max_challenge_size_bytes = 1500

    too_big = cli.post(
        f"/api/v1/challenges/{ch_id}/files",
        files={"file": ("big.bin", b"A" * 2048, "application/octet-stream")},
        headers={"X-CSRF-Token": csrf},
    )
    assert too_big.status_code == 413

    first = cli.post(
        f"/api/v1/challenges/{ch_id}/files",
        files={"file": ("part1.bin", b"A" * 900, "application/octet-stream")},
        headers={"X-CSRF-Token": csrf},
    )
    assert first.status_code == 201

    exceeds_challenge = cli.post(
        f"/api/v1/challenges/{ch_id}/files",
        files={"file": ("part2.bin", b"B" * 800, "application/octet-stream")},
        headers={"X-CSRF-Token": csrf},
    )
    assert exceeds_challenge.status_code == 413
