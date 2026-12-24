"""P0-2 regression tests: server-side Finding/Note flag scrubbing (P0-2A) and Writeup export safety (P0-2B)."""

from __future__ import annotations

import json
from typing import Any
import uuid

from fastapi.testclient import TestClient
from sqlalchemy import select

from app.db.models import AuditLog, Finding, Note, TimelineEvent


def _assert_secret_absent(container: Any, secret: str, context: str) -> None:
    """Verify synthetic secret does not appear anywhere in container without printing plaintext on failure."""
    serialized = container if isinstance(container, str) else json.dumps(container, default=str)
    if secret in serialized:
        raise AssertionError(f"Plaintext secret leaked in {context}")


def _create_challenge(
    cli: TestClient,
    csrf: str,
    *,
    title: str,
    flag_format_regex: str | None = None,
) -> str:
    body: dict[str, Any] = {"title": title, "category": "crypto"}
    if flag_format_regex is not None:
        body["flag_format_regex"] = flag_format_regex
    resp = cli.post("/api/v1/challenges", json=body, headers={"X-CSRF-Token": csrf})
    assert resp.status_code == 201
    return str(resp.json()["id"])


def test_p0_2a_finding_post_and_patch_scrub_default_custom_and_multiple_flags(
    app: Any,
    member_client: tuple[TestClient, str],
) -> None:
    """Covers P0-2A: default + custom + multiple flags in POST/PATCH Finding, Markdown preservation, DB & audit/timeline."""
    cli, csrf = member_client
    hdr = {"X-CSRF-Token": csrf}

    sec_default_1 = "finding_default_secret_8101"
    sec_default_2 = "finding_second_secret_8102"
    sec_custom = "445566AABBCC"
    sec_patch_def = "finding_patched_default_8103"
    sec_patch_dyn = "918273"
    sec_patch_dyn_body = "dyn_prebrace_secret_8104"

    ch_id = _create_challenge(
        cli,
        csrf,
        title="P02AFindingScrub",
        flag_format_regex=r"TOKEN-[0-9A-F]{12}-END",
    )

    md_content = (
        "## Evidence Summary\n"
        "- Observed header `0x89504e47` at offset `0x00`.\n"
        f"- Primary match: `CTF{{{sec_default_1}}}` and secondary `picoCTF{{{sec_default_2}}}`.\n"
        f"- Custom match: TOKEN-{sec_custom}-END inside comment.\n"
        "```python\nprint('ordinary code block preserved')\n```"
    )
    create_resp = cli.post(
        f"/api/v1/challenges/{ch_id}/findings",
        json={
            "title": f"Decoded header with CTF{{{sec_default_1}}} & TOKEN-{sec_custom}-END",
            "category": f"CTF{{{sec_default_1}}}",
            "severity": "high",
            "confidence": "confirmed",
            "content": md_content,
            "evidence_json": {
                "offset": 64,
                "raw_match": f"FLAG{{{sec_default_2}}}",
                "custom_list": [f"TOKEN-{sec_custom}-END", "benign_marker"],
            },
        },
        headers=hdr,
    )
    assert create_resp.status_code == 201
    fd_json = create_resp.json()
    fd_id = fd_json["id"]

    for tok in (sec_default_1, sec_default_2, sec_custom):
        _assert_secret_absent(fd_json, tok, "POST /findings response")

    # Non-flag text and Markdown formatting must remain intact
    assert "## Evidence Summary" in fd_json["content"]
    assert "- Observed header `0x89504e47` at offset `0x00`." in fd_json["content"]
    assert "```python\nprint('ordinary code block preserved')\n```" in fd_json["content"]
    assert "CTF{***REDACTED***}" in fd_json["content"]
    assert "picoCTF{***REDACTED***}" in fd_json["content"]
    assert "***REDACTED***" in fd_json["content"]
    assert fd_json["evidence_json"]["offset"] == 64
    assert fd_json["evidence_json"]["custom_list"][1] == "benign_marker"

    # PATCH Finding with both default and non-literal pre-brace custom regex
    ch_dyn_id = _create_challenge(
        cli,
        csrf,
        title="P02ADynamicPrebraceFinding",
        flag_format_regex=r"DYN_[0-9]{6}\{[a-z0-9_]{6,32}\}",
    )
    fd_dyn = cli.post(
        f"/api/v1/challenges/{ch_dyn_id}/findings",
        json={"title": "Initial clean finding", "content": "Initial clean evidence."},
        headers=hdr,
    ).json()

    patch_resp = cli.patch(
        f"/api/v1/challenges/{ch_dyn_id}/findings/{fd_dyn['id']}",
        json={
            "title": f"Updated title DYN_{sec_patch_dyn}{{{sec_patch_dyn_body}}}",
            "content": f"Patched markdown **bold** with HTB{{{sec_patch_def}}} and DYN_{sec_patch_dyn}{{{sec_patch_dyn_body}}}.",
        },
        headers=hdr,
    )
    assert patch_resp.status_code == 200
    patched_json = patch_resp.json()
    for tok in (sec_patch_def, sec_patch_dyn, sec_patch_dyn_body):
        _assert_secret_absent(patched_json, tok, "PATCH /findings response")
    assert "Patched markdown **bold** with" in patched_json["content"]

    # List & Dashboard endpoints must also never expose raw secrets
    listed = cli.get(f"/api/v1/challenges/{ch_id}/findings").json()
    dash = cli.get("/api/v1/dashboard/summary").json()
    for tok in (sec_default_1, sec_default_2, sec_custom, sec_patch_def, sec_patch_dyn, sec_patch_dyn_body):
        _assert_secret_absent(listed, tok, "GET /findings list")
        _assert_secret_absent(dash, tok, "GET /dashboard/summary")

    # Inspect SQLAlchemy ORM database records directly (Finding + TimelineEvent + AuditLog)
    with app.state.session_factory() as db:
        db_fd_1 = db.get(Finding, uuid.UUID(fd_id))
        db_fd_2 = db.get(Finding, uuid.UUID(fd_dyn["id"]))
        assert db_fd_1 is not None and db_fd_2 is not None

        timeline_rows = db.scalars(
            select(TimelineEvent).where(
                TimelineEvent.challenge_id.in_([uuid.UUID(ch_id), uuid.UUID(ch_dyn_id)])
            )
        ).all()
        audit_rows = db.scalars(select(AuditLog)).all()

        for tok in (sec_default_1, sec_default_2, sec_custom, sec_patch_def, sec_patch_dyn, sec_patch_dyn_body):
            _assert_secret_absent(db_fd_1.title, tok, "DB Finding 1 title")
            _assert_secret_absent(db_fd_1.category, tok, "DB Finding 1 category")
            _assert_secret_absent(db_fd_1.content, tok, "DB Finding 1 content")
            _assert_secret_absent(db_fd_1.evidence_json, tok, "DB Finding 1 evidence_json")
            _assert_secret_absent(db_fd_2.title, tok, "DB Finding 2 title")
            _assert_secret_absent(db_fd_2.content, tok, "DB Finding 2 content")
            for ev in timeline_rows:
                _assert_secret_absent(ev.summary, tok, "DB TimelineEvent.summary")
                _assert_secret_absent(ev.details_json, tok, "DB TimelineEvent.details_json")
            for au in audit_rows:
                _assert_secret_absent(au.action, tok, "DB AuditLog.action")
                _assert_secret_absent(au.metadata_json, tok, "DB AuditLog.metadata_json")


def test_p0_2a_note_post_patch_markdown_preservation_and_rbac(
    app: Any,
    admin_client: tuple[TestClient, str],
    member_client: tuple[TestClient, str],
) -> None:
    """Covers P0-2A: default + custom flags in POST/PATCH Note, Markdown preservation, unauthorized & cross-challenge rejection."""
    adm_cli, adm_csrf = admin_client
    mem_cli, mem_csrf = member_client
    mem_hdr = {"X-CSRF-Token": mem_csrf}
    adm_hdr = {"X-CSRF-Token": adm_csrf}

    sec_note_def = "note_default_secret_9201"
    sec_note_cust = "aa11bb22cc33"
    sec_note_patch = "note_patch_secret_9202"
    sec_unauth = "unauth_attempt_secret_9203"

    mem_ch = _create_challenge(
        mem_cli,
        mem_csrf,
        title="P02ANoteScrubMember",
        flag_format_regex=r"CORP\{[a-f0-9]{12}\}",
    )
    adm_ch = _create_challenge(adm_cli, adm_csrf, title="P02ANoteAdminPrivate")

    note_md = (
        "# Investigation Scratchpad\n\n"
        "1. Checked RSA modulus factorization.\n"
        f"2. Candidate recovered: `CTF{{{sec_note_def}}}` and `CORP{{{sec_note_cust}}}`.\n"
        "| Step | Status |\n| --- | --- |\n| Verify | Done |\n"
    )
    n_resp = mem_cli.post(
        f"/api/v1/challenges/{mem_ch}/notes",
        json={
            "title": f"Scratchpad CORP{{{sec_note_cust}}}",
            "content_markdown": note_md,
            "pinned": True,
        },
        headers=mem_hdr,
    )
    assert n_resp.status_code == 201
    n_json = n_resp.json()
    note_id = n_json["id"]

    for tok in (sec_note_def, sec_note_cust):
        _assert_secret_absent(n_json, tok, "POST /notes response")
    assert "# Investigation Scratchpad" in n_json["content_markdown"]
    assert "| Step | Status |" in n_json["content_markdown"]
    assert "CTF{***REDACTED***}" in n_json["content_markdown"]
    assert "CORP{***REDACTED***}" in n_json["content_markdown"]

    # PATCH Note with plaintext flag
    p_resp = mem_cli.patch(
        f"/api/v1/challenges/{mem_ch}/notes/{note_id}",
        json={
            "title": f"Pinned Note FLAG{{{sec_note_patch}}}",
            "content_markdown": f"Updated note body with THM{{{sec_note_patch}}} and *italic* text.",
        },
        headers=mem_hdr,
    )
    assert p_resp.status_code == 200
    p_json = p_resp.json()
    _assert_secret_absent(p_json, sec_note_patch, "PATCH /notes response")
    assert "Updated note body with THM{***REDACTED***} and *italic* text." == p_json["content_markdown"]

    # Cross-challenge & unauthorized checks
    adm_fd = adm_cli.post(
        f"/api/v1/challenges/{adm_ch}/findings",
        json={"title": "Admin finding", "content": "Private"},
        headers=adm_hdr,
    ).json()
    adm_note = adm_cli.post(
        f"/api/v1/challenges/{adm_ch}/notes",
        json={"title": "Admin note", "content_markdown": "Private"},
        headers=adm_hdr,
    ).json()

    # Member cannot POST/PATCH to Admin's challenge (403)
    assert (
        mem_cli.post(
            f"/api/v1/challenges/{adm_ch}/findings",
            json={"title": "Inject", "content": f"CTF{{{sec_unauth}}}"},
            headers=mem_hdr,
        ).status_code
        == 403
    )
    assert (
        mem_cli.patch(
            f"/api/v1/challenges/{adm_ch}/findings/{adm_fd['id']}",
            json={"content": f"CTF{{{sec_unauth}}}"},
            headers=mem_hdr,
        ).status_code
        == 403
    )
    assert (
        mem_cli.post(
            f"/api/v1/challenges/{adm_ch}/notes",
            json={"title": "Inject", "content_markdown": f"CTF{{{sec_unauth}}}"},
            headers=mem_hdr,
        ).status_code
        == 403
    )
    assert (
        mem_cli.patch(
            f"/api/v1/challenges/{adm_ch}/notes/{adm_note['id']}",
            json={"content_markdown": f"CTF{{{sec_unauth}}}"},
            headers=mem_hdr,
        ).status_code
        == 403
    )

    # Cross-challenge IDOR (member's own challenge URL + admin's finding/note ID -> 404)
    assert (
        mem_cli.patch(
            f"/api/v1/challenges/{mem_ch}/findings/{adm_fd['id']}",
            json={"content": "cross"},
            headers=mem_hdr,
        ).status_code
        == 404
    )
    assert (
        mem_cli.patch(
            f"/api/v1/challenges/{mem_ch}/notes/{adm_note['id']}",
            json={"content_markdown": "cross"},
            headers=mem_hdr,
        ).status_code
        == 404
    )

    # Unauthenticated client -> 401
    with TestClient(app) as anon:
        assert anon.get(f"/api/v1/challenges/{mem_ch}/findings").status_code == 401
        assert anon.get(f"/api/v1/challenges/{mem_ch}/notes").status_code == 401
        assert anon.post(f"/api/v1/challenges/{mem_ch}/findings", json={"title": "x"}).status_code == 401
        assert anon.post(f"/api/v1/challenges/{mem_ch}/notes", json={"title": "x"}).status_code == 401

    # Direct DB check on Note, TimelineEvent, and AuditLog
    with app.state.session_factory() as db:
        db_note = db.get(Note, uuid.UUID(note_id))
        assert db_note is not None
        timeline_rows = db.scalars(
            select(TimelineEvent).where(TimelineEvent.challenge_id == uuid.UUID(mem_ch))
        ).all()
        audit_rows = db.scalars(select(AuditLog)).all()

        for tok in (sec_note_def, sec_note_cust, sec_note_patch, sec_unauth):
            _assert_secret_absent(db_note.title, tok, "DB Note.title")
            _assert_secret_absent(db_note.content_markdown, tok, "DB Note.content_markdown")
            for ev in timeline_rows:
                _assert_secret_absent(ev.summary, tok, "DB Note TimelineEvent")
                _assert_secret_absent(ev.details_json, tok, "DB Note TimelineEvent details")
            for au in audit_rows:
                _assert_secret_absent(au.metadata_json, tok, "DB Note AuditLog metadata")


def test_p0_2b_writeup_save_then_export_title_narrative_lessons_and_flag_audit(
    app: Any,
    admin_client: tuple[TestClient, str],
) -> None:
    """Covers P0-2B: PUT writeup -> POST export reflects exact title, version, narrative, lessons_learned, and audited include_flag."""
    cli, csrf = admin_client
    hdr = {"X-CSRF-Token": csrf}

    confirmed_secret = "writeup_export_verified_9901"
    inline_custom_secret = "887766554433"

    ch_id = _create_challenge(
        cli,
        csrf,
        title="P02BWriteupExport",
        flag_format_regex=r"NOTEKEY-[0-9]{12}-Z",
    )

    # Vault a confirmed flag on this challenge
    fl_resp = cli.post(
        f"/api/v1/challenges/{ch_id}/flags",
        json={
            "value": f"CTF{{{confirmed_secret}}}",
            "status": "confirmed",
            "mark_challenge_solved": True,
        },
        headers=hdr,
    )
    assert fl_resp.status_code == 201

    # Initial GET /writeup returns null writeup + default_title
    init_wu = cli.get(f"/api/v1/challenges/{ch_id}/writeup").json()
    assert init_wu["writeup"] is None
    assert init_wu["default_title"] == "P02BWriteupExport — Writeup"

    # Step 1 of Save-Before-Export: PUT /writeup v1 with custom title, narrative, and lessons_learned
    put_v1 = cli.put(
        f"/api/v1/challenges/{ch_id}/writeup",
        json={
            "title": "Custom Padding Oracle Walkthrough",
            "content_markdown": (
                "Recovered block plaintext step by step.\n"
                f"Inline token NOTEKEY-{inline_custom_secret}-Z verified."
            ),
            "lessons_learned": "Always validate PKCS#7 padding in constant time.",
            "include_flag_explicit": False,
        },
        headers=hdr,
    )
    assert put_v1.status_code == 200
    assert put_v1.json()["version"] == 1

    # Step 2: POST /report/export (default include_flag=False) reflects exact v1 title, narrative, lessons, & redacts flags
    exp_v1 = cli.post(
        f"/api/v1/challenges/{ch_id}/report/export",
        json={
            "include_flag": False,
            "lessons_learned": "Always validate PKCS#7 padding in constant time.",
        },
        headers=hdr,
    )
    assert exp_v1.status_code == 200
    md_v1 = exp_v1.json()["markdown"]
    assert "### Custom Padding Oracle Walkthrough (v1)" in md_v1
    assert "Recovered block plaintext step by step." in md_v1
    assert "Always validate PKCS#7 padding in constant time." in md_v1
    _assert_secret_absent(md_v1, confirmed_secret, "default v1 report export")
    _assert_secret_absent(md_v1, inline_custom_secret, "default v1 custom inline token")

    # Simulate editing writeup title + body to v2 and immediately running Save-Before-Export with lessons_learned & include_flag=True
    put_v2 = cli.put(
        f"/api/v1/challenges/{ch_id}/writeup",
        json={
            "title": "Updated v2 Full Exploit Chain",
            "content_markdown": "Updated narrative after editing directly before export.",
            "lessons_learned": "Updated lesson: save dirty writeups automatically before export.",
            "include_flag_explicit": True,
        },
        headers=hdr,
    )
    assert put_v2.status_code == 200
    assert put_v2.json()["version"] == 2

    exp_v2 = cli.post(
        f"/api/v1/challenges/{ch_id}/report/export",
        json={
            "include_flag": True,
            "lessons_learned": "Updated lesson: save dirty writeups automatically before export.",
        },
        headers=hdr,
    )
    assert exp_v2.status_code == 200
    md_v2 = exp_v2.json()["markdown"]
    assert exp_v2.json()["included_flag"] is True
    assert "### Updated v2 Full Exploit Chain (v2)" in md_v2
    assert "Updated narrative after editing directly before export." in md_v2
    assert "Updated lesson: save dirty writeups automatically before export." in md_v2
    assert f"CTF{{{confirmed_secret}}}" in md_v2

    # Audited opt-in must still record report.exported_with_flag
    with app.state.session_factory() as db:
        flag_audits = db.scalars(
            select(AuditLog).where(
                AuditLog.action == "report.exported_with_flag",
                AuditLog.target_id == ch_id,
            )
        ).all()
        assert len(flag_audits) == 1


def test_p0_2b_frontend_writeup_save_before_export_wiring() -> None:
    """Verify ChallengeWorkspaceView & workspaceWriteupState wire dirty detection, version badge, error banner, and save-before-export."""
    from pathlib import Path

    repo_root = Path(__file__).resolve().parents[3]
    view_src = (
        repo_root / "frontend" / "src" / "features" / "challenges" / "ChallengeWorkspaceView.tsx"
    ).read_text(encoding="utf-8")
    wu_src = (
        repo_root / "frontend" / "src" / "features" / "challenges" / "workspaceWriteupState.ts"
    ).read_text(encoding="utf-8")

    for required_in_view in (
        "WriteupOperationGuard",
        "executeWriteupSaveFlow",
        "executeWriteupExportFlow",
        "isWriteupDraftDirty",
        "Unsaved changes",
        "Saving writeup...",
        "Exporting Markdown...",
        "Save & Export Markdown",
        "triggerMarkdownFileDownload",
        "persistedWriteup.version",
        "writeupError",
    ):
        assert required_in_view in view_src, f"Missing {required_in_view} in ChallengeWorkspaceView.tsx"

    for required_in_helper in (
        "deps.upsertWriteup",
        "deps.exportChallengeReport",
        "guard.tryAcquire()",
        "resetForChallengeSwitch",
    ):
        assert required_in_helper in wu_src, f"Missing {required_in_helper} in workspaceWriteupState.ts"
