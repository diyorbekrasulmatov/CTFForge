"""Integration tests for Phase 2 challenge CRUD, uploads, flags, hints, and timeline."""

from __future__ import annotations

import uuid

from fastapi.testclient import TestClient
from sqlalchemy import select

from app.db.models import Flag


def test_challenge_crud_hints_files_flags_and_timeline(
    member_client: tuple[TestClient, str],
) -> None:
    cli, csrf = member_client

    # Create challenge with tags
    create_resp = cli.post(
        "/api/v1/challenges",
        json={
            "title": "Hidden Signal",
            "category": "forensics",
            "difficulty": "easy",
            "points": 150,
            "event_name": "TestCTF",
            "description": "Inspect the attached image.",
            "remote_info": "nc 127.0.0.1 9999",
            "tags": ["png", "stego", "PNG"],
        },
        headers={"X-CSRF-Token": csrf},
    )
    assert create_resp.status_code == 201, create_resp.text
    ch = create_resp.json()
    ch_id = ch["id"]
    assert ch["tags"] == ["png", "stego"]
    assert ch["status"] == "new"

    # List & filter
    list_resp = cli.get("/api/v1/challenges?category=forensics&tag=stego&q=Hidden")
    assert list_resp.status_code == 200
    assert list_resp.json()["meta"]["total"] == 1

    # Add hint
    hint_resp = cli.post(
        f"/api/v1/challenges/{ch_id}/hints",
        json={"title": "Check header", "content": "Look at ASCII strings", "cost_points": 25},
        headers={"X-CSRF-Token": csrf},
    )
    assert hint_resp.status_code == 201
    assert hint_resp.json()["title"] == "Check header"

    # Upload file
    sample_bytes = b"\x89PNG\r\n\x1a\nFAKE_PNG_DATA_FOR_HEX_SLICE"
    up_resp = cli.post(
        f"/api/v1/challenges/{ch_id}/files",
        files={"file": ("artifact.png", sample_bytes, "image/png")},
        headers={"X-CSRF-Token": csrf},
    )
    assert up_resp.status_code == 201, up_resp.text
    file_obj = up_resp.json()
    file_id = file_obj["id"]
    assert file_obj["size_bytes"] == len(sample_bytes)

    # Hex slice
    hex_resp = cli.get(f"/api/v1/challenges/{ch_id}/files/{file_id}/hex?offset=0&limit=64")
    assert hex_resp.status_code == 200
    assert hex_resp.json()["bytes_returned"] == len(sample_bytes)
    assert hex_resp.json()["lines"][0]["hex"].startswith("89 50 4e 47")

    # Record flag -> masked in list APIs, encrypted in DB, explicit reveal works
    flag_resp = cli.post(
        f"/api/v1/challenges/{ch_id}/flags",
        json={"value": "CTF{hidden_signal_verified}", "status": "confirmed", "mark_challenge_solved": True},
        headers={"X-CSRF-Token": csrf},
    )
    assert flag_resp.status_code == 201
    flag_id = flag_resp.json()["id"]
    assert flag_resp.json()["value_masked"] == "CTF{***REDACTED***}"
    assert "hidden_signal_verified" not in flag_resp.text

    list_flags = cli.get(f"/api/v1/challenges/{ch_id}/flags")
    assert list_flags.status_code == 200
    assert "hidden_signal_verified" not in list_flags.text

    with cli.app.state.session_factory() as db:  # type: ignore[union-attr]
        db_flag = db.scalar(select(Flag).where(Flag.challenge_id == uuid.UUID(ch_id)))
        assert db_flag is not None
        assert "hidden_signal_verified" not in db_flag.value_encrypted

    reveal_resp = cli.get(f"/api/v1/challenges/{ch_id}/flags/{flag_id}/reveal")
    assert reveal_resp.status_code == 200
    assert reveal_resp.json()["value"] == "CTF{hidden_signal_verified}"

    # Verify challenge became solved and timeline captured steps
    ch_after = cli.get(f"/api/v1/challenges/{ch_id}").json()
    assert ch_after["status"] == "solved"
    assert ch_after["confirmed_flag_count"] == 1

    timeline = cli.get(f"/api/v1/challenges/{ch_id}/timeline").json()["items"]
    event_types = [e["event_type"] for e in timeline]
    assert "challenge.created" in event_types
    assert "file.uploaded" in event_types
    assert "flag.recorded" in event_types

    # Archive challenge hides it from default listing
    arch_resp = cli.post(
        f"/api/v1/challenges/{ch_id}/archive",
        headers={"X-CSRF-Token": csrf},
    )
    assert arch_resp.status_code == 200
    assert arch_resp.json()["status"] == "archived"
    assert cli.get("/api/v1/challenges").json()["meta"]["total"] == 0
    assert cli.get("/api/v1/challenges?include_archived=true").json()["meta"]["total"] == 1
