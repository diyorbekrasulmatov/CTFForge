"""Phase 8 Batch R0.4 security & functional regression tests.

Covers:
- QA-L-03: Settings strict schema (`extra="forbid"`), null/blank secret rejection,
  serialized size/depth/type/key bounds, secret/public column transitions, and RBAC/CSRF.
- QA-C-03: Locked hint plaintext concealment on GET/POST/metadata-PATCH, authorized
  idempotent unlock without point deduction, and cross-challenge/non-owner isolation.
- QA-K-01: Owner/admin-only plaintext writeup narrative policy, `Cache-Control: no-store`
  on writeup & export endpoints, default export redaction, and flag-free audit/timeline/errors.
- QA-K-02: Non-sticky one-time `include_flag` export opt-in across single-challenge
  and solved-reports exports.
- QA-EF-03: Safe plain-text/Markdown storage & escaped rendering invariants across
  Findings, Notes, Hints, Writeups, and frontend source files.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
import uuid

from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.db.models import AuditLog, ChallengeHint, Setting, TimelineEvent, Writeup
from app.schemas.auth import (
    MAX_SETTING_NESTING_DEPTH,
    MAX_SETTING_SERIALIZED_BYTES,
    MAX_SETTING_STRING_CHARS,
)


def _nested_list(depth: int, leaf: Any = "ok") -> Any:
    cur: Any = leaf
    for _ in range(depth):
        cur = [cur]
    return cur


# ==============================================================================
# GROUP A — QA-L-03: Settings Validation, Secret Handling & RBAC/CSRF
# ==============================================================================


def test_r04_qa_l_03_settings_validation_secret_transitions_and_rbac(
    app: FastAPI,
    admin_client: tuple[TestClient, str],
    member_client: tuple[TestClient, str],
) -> None:
    """Covers QA-L-03 scenarios 1-13: strict schema, null/empty/bounds, secret transitions, DB storage, RBAC, CSRF."""
    adm_cli, adm_csrf = admin_client
    mem_cli, mem_csrf = member_client
    adm_hdr = {"X-CSRF-Token": adm_csrf}
    mem_hdr = {"X-CSRF-Token": mem_csrf}

    # 1 & 6. Valid non-secret updates: string, empty string, empty dict/list, explicit null, max depth (8)
    for k, val in (
        ("site.title", "CTFForge Team Node"),
        ("site.empty_str", ""),
        ("site.empty_obj", {}),
        ("site.empty_list", []),
        ("site.explicit_null", None),
        ("site.depth_ok", _nested_list(MAX_SETTING_NESTING_DEPTH, "leaf")),
    ):
        r = adm_cli.put(
            "/api/v1/settings",
            json={"key": k, "value": val, "is_secret": False},
            headers=adm_hdr,
        )
        assert r.status_code == 200, f"{k} failed: {r.text}"
        assert r.headers.get("Cache-Control") == "no-store"
        assert r.json()["value"] == val
        assert r.json()["is_secret"] is False

    # Confirm GET /settings returns exact public representations (preserving "" vs {} vs [] vs None)
    r_list = adm_cli.get("/api/v1/settings")
    assert r_list.status_code == 200
    assert r_list.headers.get("Cache-Control") == "no-store"
    by_key = {item["key"]: item["value"] for item in r_list.json()["items"]}
    assert by_key["site.empty_str"] == ""
    assert by_key["site.empty_obj"] == {}
    assert by_key["site.empty_list"] == []
    assert by_key["site.explicit_null"] is None

    # 2, 3, 11. Valid secret update -> masked response, omitted from GET, encrypted in DB (value_json=None)
    secret_plain = "sk-live-r04-synthetic-secret-token-7788"
    r_sec = adm_cli.put(
        "/api/v1/settings",
        json={"key": "ext.api_token", "value": secret_plain, "is_secret": True},
        headers=adm_hdr,
    )
    assert r_sec.status_code == 200
    assert r_sec.json()["value"] == "[REDACTED]"
    assert r_sec.json()["is_secret"] is True
    assert secret_plain not in r_sec.text

    r_list_after_sec = adm_cli.get("/api/v1/settings")
    assert "ext.api_token" not in {i["key"] for i in r_list_after_sec.json()["items"]}
    assert secret_plain not in r_list_after_sec.text

    with app.state.session_factory() as db:
        sec_row = db.scalar(select(Setting).where(Setting.key == "ext.api_token"))
        assert sec_row is not None
        assert sec_row.is_secret is True
        assert sec_row.value_json is None
        assert sec_row.value_encrypted is not None
        assert secret_plain not in sec_row.value_encrypted
        assert app.state.vault_cipher.decrypt(sec_row.value_encrypted) == secret_plain

    # 4. Unknown input field rejected (extra="forbid")
    r_extra = adm_cli.put(
        "/api/v1/settings",
        json={"key": "site.title", "value": "ok", "is_secret": False, "unexpected": 123},
        headers=adm_hdr,
    )
    assert r_extra.status_code == 422

    # Missing value field rejected (distinct from explicit null)
    r_missing = adm_cli.put(
        "/api/v1/settings",
        json={"key": "site.missing_val", "is_secret": False},
        headers=adm_hdr,
    )
    assert r_missing.status_code == 422

    # 5 & 6 & 9. Null, empty/whitespace, and non-string secret values rejected (never encrypts "None"!)
    for bad_secret_val in (None, "", "   ", {"nested": "secret"}, 12345, True):
        r_bad_sec = adm_cli.put(
            "/api/v1/settings",
            json={"key": "ext.bad_secret", "value": bad_secret_val, "is_secret": True},
            headers=adm_hdr,
        )
        assert r_bad_sec.status_code == 422
    with app.state.session_factory() as db:
        assert db.scalar(select(Setting).where(Setting.key == "ext.bad_secret")) is None

    # Invalid key names and non-boolean is_secret rejected; secret value never echoed on 422
    sensitive_unaccepted = "UnacceptedSecretPayload_R04_9911"
    for bad_payload in (
        {"key": "../traversal", "value": sensitive_unaccepted, "is_secret": True},
        {"key": ".leading_dot", "value": sensitive_unaccepted, "is_secret": True},
        {"key": "double..dot", "value": sensitive_unaccepted, "is_secret": True},
        {"key": "valid_key", "value": sensitive_unaccepted, "is_secret": "yes"},
    ):
        r_bad = adm_cli.put("/api/v1/settings", json=bad_payload, headers=adm_hdr)
        assert r_bad.status_code == 422
        assert sensitive_unaccepted not in r_bad.text

    # 7 & 8. Oversized string, oversized serialized JSON (>16 KiB), and excessive nesting (>8) rejected
    assert (
        adm_cli.put(
            "/api/v1/settings",
            json={"key": "oversized.str", "value": "A" * (MAX_SETTING_STRING_CHARS + 1), "is_secret": False},
            headers=adm_hdr,
        ).status_code
        == 422
    )
    big_list = ["B" * 500 for _ in range((MAX_SETTING_SERIALIZED_BYTES // 500) + 5)]
    assert (
        adm_cli.put(
            "/api/v1/settings",
            json={"key": "oversized.json", "value": big_list, "is_secret": False},
            headers=adm_hdr,
        ).status_code
        == 422
    )
    assert (
        adm_cli.put(
            "/api/v1/settings",
            json={
                "key": "deep.json",
                "value": _nested_list(MAX_SETTING_NESTING_DEPTH + 1, "too_deep"),
                "is_secret": False,
            },
            headers=adm_hdr,
        ).status_code
        == 422
    )

    # 10. Switching secret -> non-secret and non-secret -> secret clears the opposite storage column safely
    assert (
        adm_cli.put(
            "/api/v1/settings",
            json={"key": "ext.api_token", "value": "public-placeholder", "is_secret": False},
            headers=adm_hdr,
        ).status_code
        == 200
    )
    with app.state.session_factory() as db:
        sw_pub = db.scalar(select(Setting).where(Setting.key == "ext.api_token"))
        assert sw_pub is not None
        assert sw_pub.is_secret is False
        assert sw_pub.value_encrypted is None
        assert sw_pub.value_json == "public-placeholder"

    assert (
        adm_cli.put(
            "/api/v1/settings",
            json={"key": "ext.api_token", "value": "rotated-secret-value-2", "is_secret": True},
            headers=adm_hdr,
        ).status_code
        == 200
    )
    with app.state.session_factory() as db:
        sw_sec = db.scalar(select(Setting).where(Setting.key == "ext.api_token"))
        assert sw_sec is not None
        assert sw_sec.is_secret is True
        assert sw_sec.value_json is None
        assert sw_sec.value_encrypted is not None
        assert "public-placeholder" not in sw_sec.value_encrypted

    # 12 & 13. Member cannot update settings (403 forbidden) & missing CSRF rejected (403 csrf_invalid)
    r_mem = mem_cli.put(
        "/api/v1/settings",
        json={"key": "member.attempt", "value": "nope", "is_secret": False},
        headers=mem_hdr,
    )
    assert r_mem.status_code == 403
    assert r_mem.json()["error"]["code"] == "forbidden"

    r_nocsrf = adm_cli.put(
        "/api/v1/settings",
        json={"key": "nocsrf.attempt", "value": "nope", "is_secret": False},
    )
    assert r_nocsrf.status_code == 403
    assert r_nocsrf.json()["error"]["code"] == "csrf_invalid"


# ==============================================================================
# GROUP B — QA-C-03: Locked Hint Concealment & Authorized Unlock
# ==============================================================================


def test_r04_qa_c_03_locked_hints_concealed_unlock_and_isolation(
    app: FastAPI,
    admin_client: tuple[TestClient, str],
    member_client: tuple[TestClient, str],
) -> None:
    """Covers QA-C-03 scenarios 1-12: concealed locked hints, idempotent unlock, zero point deduction, isolation."""
    adm_cli, adm_csrf = admin_client
    mem_cli, mem_csrf = member_client
    adm_hdr = {"X-CSRF-Token": adm_csrf}
    mem_hdr = {"X-CSRF-Token": mem_csrf}

    ch_resp = mem_cli.post(
        "/api/v1/challenges",
        json={"title": "R04HintChallenge", "category": "crypto", "points": 500},
        headers=mem_hdr,
    )
    assert ch_resp.status_code == 201
    ch_id = ch_resp.json()["id"]

    other_ch_id = adm_cli.post(
        "/api/v1/challenges",
        json={"title": "AdminOtherChallenge", "category": "web", "points": 300},
        headers=adm_hdr,
    ).json()["id"]

    # 1. New unlocked hint returns content immediately
    r_unlocked = mem_cli.post(
        f"/api/v1/challenges/{ch_id}/hints",
        json={"title": "Unlocked Tip", "content": "Visible unlocked tip text", "cost_points": 10, "is_unlocked": True},
        headers=mem_hdr,
    )
    assert r_unlocked.status_code == 201
    assert r_unlocked.json()["is_unlocked"] is True
    assert r_unlocked.json()["content"] == "Visible unlocked tip text"

    # 2 & 3 & 4. New locked hint conceals plaintext in POST and GET /hints while keeping unlocked hint visible
    locked_secret_text = "CONCEALED_LOCKED_SPOILER_R04_8821"
    r_locked = mem_cli.post(
        f"/api/v1/challenges/{ch_id}/hints",
        json={
            "title": "Locked Factoring Hint",
            "content": locked_secret_text,
            "cost_points": 75,
            "is_unlocked": False,
        },
        headers=mem_hdr,
    )
    assert r_locked.status_code == 201
    locked_id = r_locked.json()["id"]
    assert r_locked.json()["is_unlocked"] is False
    assert r_locked.json()["cost_points"] == 75
    assert r_locked.json()["content"] is None
    assert locked_secret_text not in r_locked.text

    r_get_before = mem_cli.get(f"/api/v1/challenges/{ch_id}/hints")
    assert r_get_before.status_code == 200
    assert locked_secret_text not in r_get_before.text
    items_before = {h["id"]: h for h in r_get_before.json()["items"]}
    assert items_before[r_unlocked.json()["id"]]["content"] == "Visible unlocked tip text"
    assert items_before[locked_id]["content"] is None
    assert items_before[locked_id]["cost_points"] == 75
    assert items_before[locked_id]["is_unlocked"] is False

    # Updating title/cost_points while still locked preserves DB content and STILL conceals content in response
    r_meta_patch = mem_cli.patch(
        f"/api/v1/challenges/{ch_id}/hints/{locked_id}",
        json={"cost_points": 80},
        headers=mem_hdr,
    )
    assert r_meta_patch.status_code == 200
    assert r_meta_patch.json()["content"] is None
    assert r_meta_patch.json()["cost_points"] == 80
    assert locked_secret_text not in r_meta_patch.text

    # 6 & 7. Unauthorized (anonymous + non-owner) and cross-challenge unlock/access rejected
    adm_hint = adm_cli.post(
        f"/api/v1/challenges/{other_ch_id}/hints",
        json={"title": "AdminLocked", "content": "AdminOnlyHintSecret", "is_unlocked": False},
        headers=adm_hdr,
    ).json()
    with TestClient(app) as anon:
        assert anon.get(f"/api/v1/challenges/{other_ch_id}/hints").status_code == 401
        assert anon.patch(
            f"/api/v1/challenges/{other_ch_id}/hints/{adm_hint['id']}",
            json={"is_unlocked": True},
        ).status_code == 401

    assert mem_cli.get(f"/api/v1/challenges/{other_ch_id}/hints").status_code == 403
    r_unauth_unlock = mem_cli.patch(
        f"/api/v1/challenges/{other_ch_id}/hints/{adm_hint['id']}",
        json={"is_unlocked": True},
        headers=mem_hdr,
    )
    assert r_unauth_unlock.status_code == 403
    assert "AdminOnlyHintSecret" not in r_unauth_unlock.text

    assert (
        mem_cli.patch(
            f"/api/v1/challenges/{ch_id}/hints/{adm_hint['id']}",
            json={"is_unlocked": True},
            headers=mem_hdr,
        ).status_code
        == 404
    )

    # 5, 8, 9. Authorized unlock reveals content, repeated unlock is idempotent, and zero points are deducted
    r_unlock_1 = mem_cli.patch(
        f"/api/v1/challenges/{ch_id}/hints/{locked_id}",
        json={"is_unlocked": True},
        headers=mem_hdr,
    )
    assert r_unlock_1.status_code == 200
    assert r_unlock_1.json()["is_unlocked"] is True
    assert r_unlock_1.json()["content"] == locked_secret_text
    assert r_unlock_1.json()["cost_points"] == 80

    r_unlock_2 = mem_cli.patch(
        f"/api/v1/challenges/{ch_id}/hints/{locked_id}",
        json={"is_unlocked": True},
        headers=mem_hdr,
    )
    assert r_unlock_2.status_code == 200
    assert r_unlock_2.json()["is_unlocked"] is True
    assert r_unlock_2.json()["content"] == locked_secret_text

    r_get_after = mem_cli.get(f"/api/v1/challenges/{ch_id}/hints")
    items_after = {h["id"]: h for h in r_get_after.json()["items"]}
    assert items_after[locked_id]["content"] == locked_secret_text
    assert mem_cli.get(f"/api/v1/challenges/{ch_id}").json()["points"] == 500

    # 11 & 12. Invalid hint mutations remain rejected, no DELETE endpoint exists, and Findings/Notes work normally
    assert (
        mem_cli.patch(
            f"/api/v1/challenges/{ch_id}/hints/{locked_id}",
            json={"title": "   "},
            headers=mem_hdr,
        ).status_code
        == 400
    )
    assert (
        mem_cli.patch(
            f"/api/v1/challenges/{ch_id}/hints/{locked_id}",
            json={"cost_points": -5},
            headers=mem_hdr,
        ).status_code
        == 422
    )
    assert (
        mem_cli.delete(
            f"/api/v1/challenges/{ch_id}/hints/{locked_id}",
            headers=mem_hdr,
        ).status_code
        == 405
    )
    with app.state.session_factory() as db:
        h_db = db.get(ChallengeHint, uuid.UUID(locked_id))
        assert h_db is not None and h_db.content == locked_secret_text

    assert (
        mem_cli.post(
            f"/api/v1/challenges/{ch_id}/notes",
            json={"title": "SanityNote", "content_markdown": "Notes still work cleanly."},
            headers=mem_hdr,
        ).status_code
        == 201
    )


# ==============================================================================
# GROUPS C & D — QA-K-01 & QA-K-02: Writeup Guardrails & One-Time Opt-In
# ==============================================================================


def test_r04_qa_k_01_and_qa_k_02_writeup_guardrails_nostore_and_one_time_opt_in(
    app: FastAPI,
    admin_client: tuple[TestClient, str],
    member_client: tuple[TestClient, str],
) -> None:
    """Covers QA-K-01 (1-12) & QA-K-02 (backend non-sticky opt-in across single & solved exports)."""
    adm_cli, adm_csrf = admin_client
    mem_cli, mem_csrf = member_client
    adm_hdr = {"X-CSRF-Token": adm_csrf}
    mem_hdr = {"X-CSRF-Token": mem_csrf}

    def_secret = "R04_DEF_FLAG_SECRET_5511"
    cust_secret = "R04_CUST_FLAG_SECRET_6622"
    def_flag = f"CTF{{{def_secret}}}"
    cust_flag = f"R04W{{{cust_secret}}}"

    ch_id = mem_cli.post(
        "/api/v1/challenges",
        json={
            "title": "R04WriteupChallenge",
            "category": "pwn",
            "flag_format_regex": r"R04W\{[A-Z0-9_]+\}",
        },
        headers=mem_hdr,
    ).json()["id"]

    adm_only_cid = adm_cli.post(
        "/api/v1/challenges",
        json={"title": "AdminPrivateWriteupCh", "category": "reversing"},
        headers=adm_hdr,
    ).json()["id"]
    adm_cli.put(
        f"/api/v1/challenges/{adm_only_cid}/writeup",
        json={
            "title": "Admin Private Writeup",
            "content_markdown": "Confidential admin reversing walkthrough.",
            "lessons_learned": "Admin lesson.",
        },
        headers=adm_hdr,
    )

    # Store confirmed flag in vault (marks challenge solved for solved-reports export too)
    assert (
        mem_cli.post(
            f"/api/v1/challenges/{ch_id}/flags",
            json={"value": cust_flag, "status": "confirmed", "mark_challenge_solved": True},
            headers=mem_hdr,
        ).status_code
        == 201
    )

    # 1, 2, 3, 10, 11. Owner saves & reads writeup verbatim (no-store); non-owner member blocked (403); admin allowed
    narrative_body = (
        "## Exploit Steps\n"
        f"Recovered default token {def_flag} and custom token {cust_flag} from stack leak."
    )
    r_put = mem_cli.put(
        f"/api/v1/challenges/{ch_id}/writeup",
        json={
            "title": f"Writeup {cust_flag}",
            "content_markdown": narrative_body,
            "lessons_learned": "Check canary alignment.",
            "include_flag_explicit": True,  # Must NOT stick!
        },
        headers=mem_hdr,
    )
    assert r_put.status_code == 200
    assert r_put.headers.get("Cache-Control") == "no-store"
    assert r_put.json()["content_markdown"] == narrative_body
    # QA-K-02: Backend never persists or echoes sticky include_flag_explicit=True
    assert r_put.json()["include_flag_explicit"] is False

    r_get_own = mem_cli.get(f"/api/v1/challenges/{ch_id}/writeup")
    assert r_get_own.status_code == 200
    assert r_get_own.headers.get("Cache-Control") == "no-store"
    assert r_get_own.json()["writeup"]["content_markdown"] == narrative_body
    assert r_get_own.json()["writeup"]["include_flag_explicit"] is False

    r_get_forbidden = mem_cli.get(f"/api/v1/challenges/{adm_only_cid}/writeup")
    assert r_get_forbidden.status_code == 403
    assert r_get_forbidden.headers.get("Cache-Control") == "no-store"
    assert "Confidential admin reversing walkthrough" not in r_get_forbidden.text

    r_adm_override = adm_cli.get(f"/api/v1/challenges/{ch_id}/writeup")
    assert r_adm_override.status_code == 200
    assert r_adm_override.headers.get("Cache-Control") == "no-store"

    # 4, 5 & QA-K-02: Default export (even after PUT sent include_flag_explicit=True!) redacts BOTH default & custom flags
    r_exp_default = mem_cli.post(
        f"/api/v1/challenges/{ch_id}/report/export",
        json={},
        headers=mem_hdr,
    )
    assert r_exp_default.status_code == 200
    assert r_exp_default.headers.get("Cache-Control") == "no-store"
    assert r_exp_default.json()["included_flag"] is False
    assert def_secret not in r_exp_default.json()["markdown"]
    assert cust_secret not in r_exp_default.json()["markdown"]
    assert cust_secret not in r_exp_default.json()["filename"]

    # 6, 7, 8 & QA-K-02: Explicit one-time include_flag=True includes flag, audits it, and stores NO raw flag in AuditLog/Timeline
    r_exp_optin = mem_cli.post(
        f"/api/v1/challenges/{ch_id}/report/export",
        json={"include_flag": True},
        headers=mem_hdr,
    )
    assert r_exp_optin.status_code == 200
    assert r_exp_optin.headers.get("Cache-Control") == "no-store"
    assert r_exp_optin.json()["included_flag"] is True
    assert cust_flag in r_exp_optin.json()["markdown"]

    # Subsequent export without include_flag=True immediately returns to redacted!
    r_exp_next = mem_cli.post(
        f"/api/v1/challenges/{ch_id}/report/export",
        json={"include_flag": False},
        headers=mem_hdr,
    )
    assert r_exp_next.status_code == 200
    assert r_exp_next.json()["included_flag"] is False
    assert def_secret not in r_exp_next.json()["markdown"]
    assert cust_secret not in r_exp_next.json()["markdown"]

    # Solved-reports export: default redacted, explicit opt-in audited, subsequent default redacted, no-store header set
    r_solved_def = mem_cli.get("/api/v1/reports/export-solved")
    assert r_solved_def.status_code == 200
    assert r_solved_def.headers.get("Cache-Control") == "no-store"
    assert r_solved_def.json()["included_flag"] is False
    assert def_secret not in r_solved_def.json()["markdown"]
    assert cust_secret not in r_solved_def.json()["markdown"]
    assert "Confidential admin reversing walkthrough" not in r_solved_def.json()["markdown"]

    r_solved_optin = mem_cli.get("/api/v1/reports/export-solved?include_flag=true")
    assert r_solved_optin.status_code == 200
    assert r_solved_optin.headers.get("Cache-Control") == "no-store"
    assert r_solved_optin.json()["included_flag"] is True
    assert cust_flag in r_solved_optin.json()["markdown"]

    r_solved_after = mem_cli.get("/api/v1/reports/export-solved")
    assert r_solved_after.status_code == 200
    assert r_solved_after.json()["included_flag"] is False
    assert cust_secret not in r_solved_after.json()["markdown"]

    with app.state.session_factory() as db:
        wu_row = db.scalar(select(Writeup).where(Writeup.challenge_id == uuid.UUID(ch_id)))
        assert wu_row is not None and wu_row.include_flag_explicit is False

        audits = db.scalars(
            select(AuditLog).where(
                AuditLog.action.in_(["report.exported_with_flag", "report.exported_solved_with_flag"])
            )
        ).all()
        assert len(audits) >= 2
        dumped_audits = json.dumps([a.metadata_json for a in audits])
        assert def_secret not in dumped_audits and cust_secret not in dumped_audits

        tml_rows = db.scalars(
            select(TimelineEvent).where(TimelineEvent.challenge_id == uuid.UUID(ch_id))
        ).all()
        dumped_tml = json.dumps([t.summary for t in tml_rows])
        assert def_secret not in dumped_tml and cust_secret not in dumped_tml

    # 9. Validation errors on writeup/export never echo submitted narrative or lessons_learned
    secret_draft_canary = "UNSAVED_SECRET_EXPORT_LESSON_CANARY_9001"
    r_bad_export = mem_cli.post(
        f"/api/v1/challenges/{ch_id}/report/export",
        json={"include_flag": False, "lessons_learned": secret_draft_canary, "extra_bad": 1},
        headers=mem_hdr,
    )
    assert r_bad_export.status_code == 422
    assert r_bad_export.headers.get("Cache-Control") == "no-store"
    assert secret_draft_canary not in r_bad_export.text


# ==============================================================================
# GROUP E — QA-EF-03: Safe HTML/Markdown Rendering & Source Invariants
# ==============================================================================


def test_r04_qa_ef_03_safe_html_markdown_rendering_and_frontend_invariants(
    member_client: tuple[TestClient, str],
) -> None:
    """Covers QA-EF-03: Synthetic XSS payloads across Findings/Notes/Hints/Writeups + frontend zero-raw-HTML invariants."""
    cli, csrf = member_client
    hdr = {"X-CSRF-Token": csrf}

    ch_id = cli.post(
        "/api/v1/challenges",
        json={"title": "R04XssPayloadCheck", "category": "web"},
        headers=hdr,
    ).json()["id"]

    xss_payloads = (
        "<script>alert(1)</script>\n"
        "<img src=x onerror=alert(1)>\n"
        "[click me](javascript:alert(document.cookie))\n"
        "```html\n<svg onload=alert(1)></svg>\n```\n"
        "Plain angle check: offset < 0x100 && size > 0x20"
    )

    r_f = cli.post(
        f"/api/v1/challenges/{ch_id}/findings",
        json={"title": "XSS Finding <script>1</script>", "category": "web", "content": xss_payloads},
        headers=hdr,
    )
    assert r_f.status_code == 201
    assert "<script>alert(1)</script>" in r_f.json()["content"]
    assert "offset < 0x100 && size > 0x20" in r_f.json()["content"]

    r_n = cli.post(
        f"/api/v1/challenges/{ch_id}/notes",
        json={"title": "XSS Note <img src=x onerror=1>", "content_markdown": xss_payloads},
        headers=hdr,
    )
    assert r_n.status_code == 201
    assert "<img src=x onerror=alert(1)>" in r_n.json()["content_markdown"]

    r_h = cli.post(
        f"/api/v1/challenges/{ch_id}/hints",
        json={"title": "XSS Hint", "content": xss_payloads, "is_unlocked": True},
        headers=hdr,
    )
    assert r_h.status_code == 201
    assert "```html" in r_h.json()["content"]

    r_w = cli.put(
        f"/api/v1/challenges/{ch_id}/writeup",
        json={"title": "XSS Writeup", "content_markdown": xss_payloads, "lessons_learned": "<b onmouseover=alert(1)>lesson</b>"},
        headers=hdr,
    )
    assert r_w.status_code == 200
    assert "javascript:alert(document.cookie)" in r_w.json()["content_markdown"]

    # Frontend source & dependency invariants: zero raw HTML sinks, zero unapproved Markdown packages
    repo_root = Path(__file__).resolve().parents[3]
    fe_src = repo_root / "frontend" / "src"
    pkg_json = json.loads((repo_root / "frontend" / "package.json").read_text(encoding="utf-8"))

    assert set(pkg_json.get("dependencies", {}).keys()) == {
        "framer-motion",
        "lucide-react",
        "react",
        "react-dom",
    }

    forbidden_html_sinks = (
        "dangerouslySetInnerHTML",
        ".innerHTML",
        ".outerHTML",
        "insertAdjacentHTML",
        "document.write(",
    )
    ts_files = sorted(
        p
        for p in fe_src.rglob("*")
        if p.is_file() and p.suffix in (".ts", ".tsx") and not p.name.endswith(".test.ts")
    )
    assert len(ts_files) >= 20
    for src_file in ts_files:
        txt = src_file.read_text(encoding="utf-8")
        for sink in forbidden_html_sinks:
            assert sink not in txt, f"Unsafe HTML sink {sink!r} found in {src_file}"

    # Verify R0.4 UI guardrails are wired in SettingsView, ChallengeWorkspaceView, and ReportsView
    settings_view = (fe_src / "features" / "settings" / "SettingsView.tsx").read_text(encoding="utf-8")
    ws_view = (fe_src / "features" / "challenges" / "ChallengeWorkspaceView.tsx").read_text(encoding="utf-8")
    reports_view = (fe_src / "features" / "reports" / "ReportsView.tsx").read_text(encoding="utf-8")

    assert "executeSettingSaveFlow" in settings_view
    assert "disabled={saving}" in settings_view
    assert "executeHintUnlock" in ws_view
    assert "createInitialIncludeFlagOptIn" in ws_view
    assert "onResetIncludeFlag" in ws_view
    assert "toSafePlainTextDisplay" in ws_view
    assert "executeSolvedReportsExportFlow" in reports_view
    assert "toSafePlainTextDisplay" in reports_view
