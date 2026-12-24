"""P1-1A regression tests: challenge creation/editing, custom flag_format_regex, tags/filters, and hint management."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient


def test_p1_1a_create_edit_and_clear_challenge_fields_custom_flag_regex_and_tags(
    member_client: tuple[TestClient, str],
) -> None:
    """Covers P1-1A scenarios 1-5 & 12: create + edit all fields, custom regex scrubbing, tag dedup, clear regex, and validation errors."""
    cli, csrf = member_client
    hdr = {"X-CSRF-Token": csrf}

    # 1 & 2: Create Challenge with custom flag_format_regex, points, event_name, remote_info, and mixed-case duplicate tags
    create_resp = cli.post(
        "/api/v1/challenges",
        json={
            "title": "  RSA Broadcast Vault  ",
            "category": "crypto",
            "difficulty": "hard",
            "points": 400,
            "event_name": "  Quals 2026  ",
            "description": "Recover message from three small-e ciphertexts.",
            "flag_format_regex": r"P1VAULT-[0-9A-F]{8}-END",
            "remote_info": "  nc vault.challenge.local 31337  ",
            "tags": ["RSA", "broadcast", "rsa", "  CRT  "],
        },
        headers=hdr,
    )
    assert create_resp.status_code == 201, create_resp.text
    created = create_resp.json()
    ch_id = str(created["id"])

    assert created["title"] == "RSA Broadcast Vault"
    assert created["category"] == "crypto"
    assert created["difficulty"] == "hard"
    assert created["points"] == 400
    assert created["event_name"] == "Quals 2026"
    assert created["description"] == "Recover message from three small-e ciphertexts."
    assert created["flag_format_regex"] == r"P1VAULT-[0-9A-F]{8}-END"
    assert created["remote_info"] == "nc vault.challenge.local 31337"
    assert created["tags"] == ["broadcast", "crt", "rsa"]

    # Verify custom flag_format_regex actively scrubs custom flag tokens in Findings (P0-2A integration)
    secret_hex = "AABB1122"
    fd_resp = cli.post(
        f"/api/v1/challenges/{ch_id}/findings",
        json={
            "title": "Decoded broadcast token",
            "category": "crypto",
            "content": f"Recovered custom token P1VAULT-{secret_hex}-END.",
        },
        headers=hdr,
    )
    assert fd_resp.status_code == 201
    assert secret_hex not in fd_resp.text
    assert "***REDACTED***" in fd_resp.json()["content"]

    # 12: Invalid/unsafe regex or blank title on PATCH returns 400 without corrupting persisted challenge
    bad_rx = cli.patch(
        f"/api/v1/challenges/{ch_id}",
        json={"flag_format_regex": "[unclosed_group"},
        headers=hdr,
    )
    assert bad_rx.status_code == 400
    assert "flag_format_regex" in bad_rx.json()["error"]["message"]

    blank_title = cli.patch(
        f"/api/v1/challenges/{ch_id}",
        json={"title": "    "},
        headers=hdr,
    )
    assert blank_title.status_code == 400

    unchanged = cli.get(f"/api/v1/challenges/{ch_id}").json()
    assert unchanged["title"] == "RSA Broadcast Vault"
    assert unchanged["flag_format_regex"] == r"P1VAULT-[0-9A-F]{8}-END"

    # 3 & 5: Edit all supported challenge fields including updated custom regex and edited tags
    edit_resp = cli.patch(
        f"/api/v1/challenges/{ch_id}",
        json={
            "title": "Wiener Continued Fraction",
            "category": "forensics",
            "difficulty": "insane",
            "points": 500,
            "event_name": "Finals 2026",
            "description": "Updated description after triage.",
            "flag_format_regex": r"FINALS\{[a-z0-9_]{6,24}\}",
            "remote_info": "nc finals.challenge.local 9001",
            "tags": ["wiener", "pcap", "WIENER"],
        },
        headers=hdr,
    )
    assert edit_resp.status_code == 200, edit_resp.text
    edited = edit_resp.json()
    assert edited["title"] == "Wiener Continued Fraction"
    assert edited["category"] == "forensics"
    assert edited["difficulty"] == "insane"
    assert edited["points"] == 500
    assert edited["event_name"] == "Finals 2026"
    assert edited["description"] == "Updated description after triage."
    assert edited["flag_format_regex"] == r"FINALS\{[a-z0-9_]{6,24}\}"
    assert edited["remote_info"] == "nc finals.challenge.local 9001"
    assert edited["tags"] == ["pcap", "wiener"]

    # 4 & 5: Clear custom flag_format_regex, points, event_name, remote_info, and tags cleanly
    clear_resp = cli.patch(
        f"/api/v1/challenges/{ch_id}",
        json={
            "points": None,
            "event_name": "",
            "flag_format_regex": None,
            "remote_info": "   ",
            "tags": [],
        },
        headers=hdr,
    )
    assert clear_resp.status_code == 200
    cleared = clear_resp.json()
    assert cleared["points"] is None
    assert cleared["event_name"] is None
    assert cleared["flag_format_regex"] is None
    assert cleared["remote_info"] is None
    assert cleared["tags"] == []


def test_p1_1a_difficulty_tag_combined_and_reset_filters_api(
    member_client: tuple[TestClient, str],
) -> None:
    """Covers P1-1A scenarios 7, 8, 9 & 10: server-side difficulty, tag, combined, and reset filters."""
    cli, csrf = member_client
    hdr = {"X-CSRF-Token": csrf}

    ch1 = cli.post(
        "/api/v1/challenges",
        json={
            "title": "Easy Caesar Warmup",
            "category": "crypto",
            "difficulty": "easy",
            "tags": ["classical", "warmup"],
        },
        headers=hdr,
    ).json()
    ch2 = cli.post(
        "/api/v1/challenges",
        json={
            "title": "Hard Elliptic Curve",
            "category": "crypto",
            "difficulty": "hard",
            "tags": ["ecc", "lattice"],
        },
        headers=hdr,
    ).json()
    ch3 = cli.post(
        "/api/v1/challenges",
        json={
            "title": "Hard Heap Forensics",
            "category": "forensics",
            "difficulty": "hard",
            "tags": ["heap", "lattice"],
        },
        headers=hdr,
    ).json()

    # 7: Difficulty filter
    hard_list = cli.get("/api/v1/challenges?difficulty=hard").json()
    hard_ids = {item["id"] for item in hard_list["items"]}
    assert ch2["id"] in hard_ids and ch3["id"] in hard_ids
    assert ch1["id"] not in hard_ids

    # 8: Tag filter
    ecc_list = cli.get("/api/v1/challenges?tag=ecc").json()
    assert [item["id"] for item in ecc_list["items"]] == [ch2["id"]]

    # 9: Combined filters (category + difficulty + tag + q)
    combined = cli.get(
        "/api/v1/challenges?category=crypto&difficulty=hard&tag=lattice&q=Elliptic"
    ).json()
    assert [item["id"] for item in combined["items"]] == [ch2["id"]]

    # 10: Unfiltered reset returns all active challenges
    reset_all = cli.get("/api/v1/challenges").json()
    all_ids = {item["id"] for item in reset_all["items"]}
    assert {ch1["id"], ch2["id"], ch3["id"]}.issubset(all_ids)


def test_p1_1a_hint_editing_cost_preservation_locked_rbac_and_cross_challenge_isolation(
    app: Any,
    admin_client: tuple[TestClient, str],
    member_client: tuple[TestClient, str],
) -> None:
    """Covers P1-1A scenario 11 & hint security: edit content, preserve cost_points, reveal locked hint, and enforce RBAC/IDOR."""
    adm_cli, adm_csrf = admin_client
    mem_cli, mem_csrf = member_client
    adm_hdr = {"X-CSRF-Token": adm_csrf}
    mem_hdr = {"X-CSRF-Token": mem_csrf}

    # Admin creates a private challenge with an unrevealed (locked) hint
    adm_ch = adm_cli.post(
        "/api/v1/challenges",
        json={"title": "AdminPrivateHintChallenge", "category": "crypto"},
        headers=adm_hdr,
    ).json()["id"]
    adm_locked_hint = adm_cli.post(
        f"/api/v1/challenges/{adm_ch}/hints",
        json={
            "title": "Private Spoiler",
            "content": "Admin confidential hint body",
            "cost_points": 100,
            "is_unlocked": False,
        },
        headers=adm_hdr,
    ).json()

    # Unauthorized & non-owner member cannot read or edit unrevealed hints
    with TestClient(app) as anon:
        assert anon.get(f"/api/v1/challenges/{adm_ch}/hints").status_code == 401
        assert (
            anon.patch(
                f"/api/v1/challenges/{adm_ch}/hints/{adm_locked_hint['id']}",
                json={"is_unlocked": True},
            ).status_code
            == 401
        )
    assert mem_cli.get(f"/api/v1/challenges/{adm_ch}/hints").status_code == 403
    assert (
        mem_cli.patch(
            f"/api/v1/challenges/{adm_ch}/hints/{adm_locked_hint['id']}",
            json={"content": "tamper"},
            headers=mem_hdr,
        ).status_code
        == 403
    )

    # Member creates two own challenges to verify hint editing, cost preservation, unlock, and cross-challenge isolation
    ch_a = mem_cli.post(
        "/api/v1/challenges",
        json={"title": "MemberHintChallengeA", "category": "forensics"},
        headers=mem_hdr,
    ).json()["id"]
    ch_b = mem_cli.post(
        "/api/v1/challenges",
        json={"title": "MemberHintChallengeB", "category": "forensics"},
        headers=mem_hdr,
    ).json()["id"]

    hint_a = mem_cli.post(
        f"/api/v1/challenges/{ch_a}/hints",
        json={
            "title": "Check PNG chunks",
            "content": "Initial hint text",
            "cost_points": 35,
            "is_unlocked": False,
        },
        headers=mem_hdr,
    ).json()
    assert hint_a["cost_points"] == 35
    assert hint_a["is_unlocked"] is False

    # Cross-challenge hint PATCH rejected with 404
    assert (
        mem_cli.patch(
            f"/api/v1/challenges/{ch_b}/hints/{hint_a['id']}",
            json={"content": "cross-challenge edit attempt"},
            headers=mem_hdr,
        ).status_code
        == 404
    )

    # Edit content only -> preserves cost_points=35 and is_unlocked=False
    patch_content = mem_cli.patch(
        f"/api/v1/challenges/{ch_a}/hints/{hint_a['id']}",
        json={"content": "Updated: inspect ancillary chunks after IDAT."},
        headers=mem_hdr,
    )
    assert patch_content.status_code == 200
    assert patch_content.json()["content"] == "Updated: inspect ancillary chunks after IDAT."
    assert patch_content.json()["cost_points"] == 35
    assert patch_content.json()["is_unlocked"] is False

    # Unlock / reveal hint -> preserves title, content, and cost_points
    unlock_resp = mem_cli.patch(
        f"/api/v1/challenges/{ch_a}/hints/{hint_a['id']}",
        json={"is_unlocked": True},
        headers=mem_hdr,
    )
    assert unlock_resp.status_code == 200
    assert unlock_resp.json()["is_unlocked"] is True
    assert unlock_resp.json()["cost_points"] == 35

    # Blank title rejected with 400 without overwriting persisted hint
    assert (
        mem_cli.patch(
            f"/api/v1/challenges/{ch_a}/hints/{hint_a['id']}",
            json={"title": "   "},
            headers=mem_hdr,
        ).status_code
        == 400
    )
    listed = mem_cli.get(f"/api/v1/challenges/{ch_a}/hints").json()["items"]
    assert len(listed) == 1
    assert listed[0]["title"] == "Check PNG chunks"


def test_p1_1a_frontend_wiring_tags_filters_hints_and_no_unsupported_deletes() -> None:
    """Covers P1-1A scenario 6 & safety invariants: tags on cards + workspace, filters, hint edit, no browser RegExp eval, no hard delete."""
    repo_root = Path(__file__).resolve().parents[3]
    list_src = (
        repo_root / "frontend" / "src" / "features" / "challenges" / "ChallengesListView.tsx"
    ).read_text(encoding="utf-8")
    ws_src = (
        repo_root / "frontend" / "src" / "features" / "challenges" / "ChallengeWorkspaceView.tsx"
    ).read_text(encoding="utf-8")
    state_src = (
        repo_root / "frontend" / "src" / "features" / "challenges" / "challengeManagementState.ts"
    ).read_text(encoding="utf-8")
    client_src = (repo_root / "frontend" / "src" / "api" / "client.ts").read_text(encoding="utf-8")

    # Create form + tags on cards + difficulty/tag/reset filters in ChallengesListView
    for token in (
        "create-ch-flag-regex",
        'aria-label="Filter difficulty"',
        'aria-label="Filter tag"',
        "Reset Filters",
        "ch.tags.map",
    ):
        assert token in list_src, f"Missing {token} in ChallengesListView.tsx"

    # Challenge Edit + tags in header + Hint Edit & Unlock in ChallengeWorkspaceView
    for token in (
        "Edit Challenge",
        "edit-ch-flag-regex",
        "challenge.tags.map",
        "executeChallengeEditSave",
        "executeHintEditSave",
        "Unlock Hint",
        "Save Hint",
    ):
        assert token in ws_src, f"Missing {token} in ChallengeWorkspaceView.tsx"

    # API client wires difficulty/tag filters & updateHint without inventing challenge/hint DELETE routes
    assert "buildChallengesListPath" in client_src
    assert "updateHint:" in client_src
    assert "deleteChallenge" not in client_src
    assert "deleteHint" not in client_src

    # Must not evaluate user flag_format_regex via new RegExp in browser
    for fname, src in (
        ("challengeManagementState.ts", state_src),
        ("ChallengesListView.tsx", list_src),
        ("ChallengeWorkspaceView.tsx", ws_src),
    ):
        assert "new RegExp" not in src, f"Browser RegExp evaluation forbidden in {fname}"
