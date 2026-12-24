"""P1-3 regression tests: Findings CRUD (P1-3A), Notes CRUD & pinning (P1-3B), Flag candidate lifecycle (P1-3C), and attribution/async safety (P1-3D)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
import uuid

from fastapi.testclient import TestClient
from sqlalchemy import select

from app.core.crypto import VaultCipher
from app.db.models import AuditLog, ChallengeFile, Finding, Flag, Job, Note, TimelineEvent


def _assert_secret_absent(container: Any, secret_body: str, context: str) -> None:
    """Assert synthetic secret body is absent without printing plaintext flags into test output."""
    serialized = container if isinstance(container, str) else json.dumps(container, default=str)
    if secret_body in serialized:
        raise AssertionError(f"Plaintext secret body leaked in {context}")


def _create_challenge(
    cli: TestClient,
    csrf: str,
    *,
    title: str,
    category: str = "forensics",
    flag_format_regex: str | None = None,
) -> str:
    body: dict[str, Any] = {"title": title, "category": category}
    if flag_format_regex is not None:
        body["flag_format_regex"] = flag_format_regex
    resp = cli.post("/api/v1/challenges", json=body, headers={"X-CSRF-Token": csrf})
    assert resp.status_code == 201
    return str(resp.json()["id"])


def test_p1_3a_finding_crud_attribution_isolation_and_flag_scrubbing(
    app: Any,
    admin_client: tuple[TestClient, str],
    member_client: tuple[TestClient, str],
) -> None:
    """Covers P1-3A scenarios 1-8: Finding create/edit/delete, file/job attribution validation, cross-challenge isolation, unrelated evidence preservation, and default + custom flag scrubbing."""
    adm_cli, adm_csrf = admin_client
    mem_cli, mem_csrf = member_client
    mem_hdr = {"X-CSRF-Token": mem_csrf}
    adm_hdr = {"X-CSRF-Token": adm_csrf}

    sec_def_create = "p13a_default_create_9011"
    sec_cus_create = "ABCD9012EF34"
    sec_def_patch = "p13a_default_patch_9013"
    sec_cus_patch = "99887766AABB"

    ch_a = _create_challenge(
        mem_cli,
        mem_csrf,
        title="P13AFindingsA",
        category="forensics",
        flag_format_regex=r"VAULT-[0-9A-F]{12}-KEY",
    )
    ch_b = _create_challenge(mem_cli, mem_csrf, title="P13AFindingsB", category="crypto")
    adm_ch = _create_challenge(adm_cli, adm_csrf, title="P13AAdminChallenge")

    # Upload files & create jobs on ch_a and ch_b to validate attribution
    f_a = str(
        mem_cli.post(
            f"/api/v1/challenges/{ch_a}/files",
            files={"file": ("evidence_a.bin", b"EVIDENCE_A_BYTES", "application/octet-stream")},
            headers=mem_hdr,
        ).json()["id"]
    )
    f_b = str(
        mem_cli.post(
            f"/api/v1/challenges/{ch_b}/files",
            files={"file": ("evidence_b.bin", b"EVIDENCE_B_BYTES", "application/octet-stream")},
            headers=mem_hdr,
        ).json()["id"]
    )

    with app.state.session_factory() as db:
        job_a = Job(
            challenge_id=uuid.UUID(ch_a),
            file_id=uuid.UUID(f_a),
            tool_id="strings",
            worker_profile="light",
            status="succeeded",
            params_json={},
            equivalent_cli="strings evidence_a.bin",
            exit_code=0,
        )
        job_b = Job(
            challenge_id=uuid.UUID(ch_b),
            file_id=uuid.UUID(f_b),
            tool_id="file",
            worker_profile="light",
            status="succeeded",
            params_json={},
            equivalent_cli="file evidence_b.bin",
            exit_code=0,
        )
        db.add_all([job_a, job_b])
        db.commit()
        job_a_id = str(job_a.id)
        job_b_id = str(job_b.id)

    # Also create an unrelated Note and Flag on ch_a to prove Finding deletion leaves them untouched (#3)
    note_keep_id = str(
        mem_cli.post(
            f"/api/v1/challenges/{ch_a}/notes",
            json={"title": "KeepNoteA", "content_markdown": "Unrelated note"},
            headers=mem_hdr,
        ).json()["id"]
    )
    flag_keep_id = str(
        mem_cli.post(
            f"/api/v1/challenges/{ch_a}/flags",
            json={"value": "VAULT-112233445566-KEY", "status": "candidate", "mark_challenge_solved": False},
            headers=mem_hdr,
        ).json()["id"]
    )

    # 5: Foreign file_id or job_id on create is rejected (400)
    assert (
        mem_cli.post(
            f"/api/v1/challenges/{ch_a}/findings",
            json={"title": "BadFileRef", "file_id": f_b},
            headers=mem_hdr,
        ).status_code
        == 400
    )
    assert (
        mem_cli.post(
            f"/api/v1/challenges/{ch_a}/findings",
            json={"title": "BadJobRef", "job_id": job_b_id},
            headers=mem_hdr,
        ).status_code
        == 400
    )

    # 1, 6, 7, 8: Create Finding with file_id, job_id, evidence_json, and verify default + custom flag scrubbing
    created_resp = mem_cli.post(
        f"/api/v1/challenges/{ch_a}/findings",
        json={
            "title": f"Carved header CTF{{{sec_def_create}}}",
            "category": "forensics",
            "severity": "high",
            "confidence": "hypothesis",
            "content": f"Matched marker CTF{{{sec_def_create}}} and VAULT-{sec_cus_create}-KEY at offset 0x40.",
            "file_id": f_a,
            "job_id": job_a_id,
            "evidence_json": {
                "offset": "0x40",
                "raw_sample": f"VAULT-{sec_cus_create}-KEY",
            },
        },
        headers=mem_hdr,
    )
    assert created_resp.status_code == 201
    fd = created_resp.json()
    fd_id = str(fd["id"])
    assert fd["file_id"] == f_a
    assert fd["job_id"] == job_a_id
    assert fd["confidence"] == "hypothesis"
    assert fd["evidence_json"]["offset"] == "0x40"
    _assert_secret_absent(fd, sec_def_create, "POST /findings response")
    _assert_secret_absent(fd, sec_cus_create, "POST /findings custom flag response")

    # 2, 5, 6, 7, 8: Edit Finding content/category/confidence/severity; preserve attribution; reject foreign file/job on PATCH; scrub flags
    assert (
        mem_cli.patch(
            f"/api/v1/challenges/{ch_a}/findings/{fd_id}",
            json={"file_id": f_b},
            headers=mem_hdr,
        ).status_code
        == 400
    )
    assert (
        mem_cli.patch(
            f"/api/v1/challenges/{ch_a}/findings/{fd_id}",
            json={"job_id": job_b_id},
            headers=mem_hdr,
        ).status_code
        == 400
    )

    patched_resp = mem_cli.patch(
        f"/api/v1/challenges/{ch_a}/findings/{fd_id}",
        json={
            "title": "Confirmed carved PNG trailer",
            "category": "stego",
            "severity": "critical",
            "confidence": "confirmed",
            "content": f"Verified trailer FLAG{{{sec_def_patch}}} and VAULT-{sec_cus_patch}-KEY.",
            "evidence_json": {"offset": "0x40", "verified": True, "leak": f"CTF{{{sec_def_patch}}}"},
        },
        headers=mem_hdr,
    )
    assert patched_resp.status_code == 200
    patched = patched_resp.json()
    assert patched["category"] == "stego"
    assert patched["severity"] == "critical"
    assert patched["confidence"] == "confirmed"
    assert patched["file_id"] == f_a
    assert patched["job_id"] == job_a_id
    assert patched["evidence_json"]["verified"] is True
    _assert_secret_absent(patched, sec_def_patch, "PATCH /findings response")
    _assert_secret_absent(patched, sec_cus_patch, "PATCH /findings custom flag response")

    with app.state.session_factory() as db:
        raw_fd = db.get(Finding, uuid.UUID(fd_id))
        assert raw_fd is not None
        for secret_tok in (sec_def_create, sec_cus_create, sec_def_patch, sec_cus_patch):
            _assert_secret_absent(raw_fd.title, secret_tok, "DB Finding.title")
            _assert_secret_absent(raw_fd.content, secret_tok, "DB Finding.content")
            _assert_secret_absent(raw_fd.evidence_json, secret_tok, "DB Finding.evidence_json")

    # 4: Cross-challenge and cross-user edit/delete rejected
    assert (
        mem_cli.patch(
            f"/api/v1/challenges/{ch_b}/findings/{fd_id}",
            json={"title": "CrossChallenge"},
            headers=mem_hdr,
        ).status_code
        == 404
    )
    assert (
        mem_cli.delete(f"/api/v1/challenges/{ch_b}/findings/{fd_id}", headers=mem_hdr).status_code
        == 404
    )

    adm_fd_id = str(
        adm_cli.post(
            f"/api/v1/challenges/{adm_ch}/findings",
            json={"title": "AdminPrivateFinding", "content": "Private"},
            headers=adm_hdr,
        ).json()["id"]
    )
    assert (
        mem_cli.patch(
            f"/api/v1/challenges/{adm_ch}/findings/{adm_fd_id}",
            json={"title": "Hijack"},
            headers=mem_hdr,
        ).status_code
        == 403
    )
    assert (
        mem_cli.delete(
            f"/api/v1/challenges/{adm_ch}/findings/{adm_fd_id}", headers=mem_hdr
        ).status_code
        == 403
    )

    # 3: Delete Finding removes only that Finding, preserving files, jobs, notes, and flags
    del_resp = mem_cli.delete(f"/api/v1/challenges/{ch_a}/findings/{fd_id}", headers=mem_hdr)
    assert del_resp.status_code == 200 and del_resp.json()["deleted"] is True
    assert mem_cli.get(f"/api/v1/challenges/{ch_a}/findings").json()["items"] == []
    assert any(
        fl["id"] == f_a for fl in mem_cli.get(f"/api/v1/challenges/{ch_a}/files").json()["items"]
    )
    assert mem_cli.get(f"/api/v1/jobs/{job_a_id}").status_code == 200
    assert any(
        nt["id"] == note_keep_id
        for nt in mem_cli.get(f"/api/v1/challenges/{ch_a}/notes").json()["items"]
    )
    assert any(
        fg["id"] == flag_keep_id
        for fg in mem_cli.get(f"/api/v1/challenges/{ch_a}/flags").json()["items"]
    )


def test_p1_3b_note_crud_pinning_markdown_isolation_and_flag_scrubbing(
    app: Any,
    admin_client: tuple[TestClient, str],
    member_client: tuple[TestClient, str],
) -> None:
    """Covers P1-3B scenarios 9-15: Note create/edit/delete/pin/unpin, Markdown formatting preservation, cross-challenge isolation, and flag scrubbing."""
    adm_cli, adm_csrf = admin_client
    mem_cli, mem_csrf = member_client
    mem_hdr = {"X-CSRF-Token": mem_csrf}
    adm_hdr = {"X-CSRF-Token": adm_csrf}

    sec_note_create = "p13b_note_create_7711"
    sec_note_custom = "CAFEBABE9911"
    sec_note_patch = "p13b_note_patch_7712"

    ch_a = _create_challenge(
        mem_cli,
        mem_csrf,
        title="P13BNotesA",
        flag_format_regex=r"NTOK-[0-9A-F]{12}",
    )
    ch_b = _create_challenge(mem_cli, mem_csrf, title="P13BNotesB")
    adm_ch = _create_challenge(adm_cli, adm_csrf, title="P13BAdminNotes")

    # Create related Finding and Flag on ch_a to prove Note deletion leaves them untouched
    keep_fd_id = str(
        mem_cli.post(
            f"/api/v1/challenges/{ch_a}/findings",
            json={"title": "KeepFindingForNoteTest", "content": "Evidence"},
            headers=mem_hdr,
        ).json()["id"]
    )
    keep_fl_id = str(
        mem_cli.post(
            f"/api/v1/challenges/{ch_a}/flags",
            json={"value": "NTOK-001122334455", "status": "candidate", "mark_challenge_solved": False},
            headers=mem_hdr,
        ).json()["id"]
    )

    # Blank title rejected
    assert (
        mem_cli.post(
            f"/api/v1/challenges/{ch_a}/notes",
            json={"title": "   ", "content_markdown": "x"},
            headers=mem_hdr,
        ).status_code
        == 400
    )

    # 9, 13, 15: Create Note with Markdown and verify default + custom flag scrubbing
    md_initial = (
        "### Offset Notes\n"
        "- Entry 1: `0x100`\n"
        f"- Redact me: CTF{{{sec_note_create}}} and NTOK-{sec_note_custom}\n"
        "```python\nx = [1, 2, 3]\n```"
    )
    n1_resp = mem_cli.post(
        f"/api/v1/challenges/{ch_a}/notes",
        json={"title": f"Initial Note CTF{{{sec_note_create}}}", "content_markdown": md_initial, "pinned": False},
        headers=mem_hdr,
    )
    assert n1_resp.status_code == 201
    n1 = n1_resp.json()
    n1_id = str(n1["id"])
    assert n1["pinned"] is False
    assert "### Offset Notes" in n1["content_markdown"]
    assert "```python\nx = [1, 2, 3]\n```" in n1["content_markdown"]
    _assert_secret_absent(n1, sec_note_create, "POST /notes response")
    _assert_secret_absent(n1, sec_note_custom, "POST /notes custom response")

    n2_resp = mem_cli.post(
        f"/api/v1/challenges/{ch_a}/notes",
        json={"title": "Second Note", "content_markdown": "Unpinned newer note", "pinned": False},
        headers=mem_hdr,
    )
    assert n2_resp.status_code == 201
    n2_id = str(n2_resp.json()["id"])

    # 12: Pin n1 -> n1 sorts first in list_notes; Unpin n1 -> n1 pinned becomes False
    pin_resp = mem_cli.patch(
        f"/api/v1/challenges/{ch_a}/notes/{n1_id}",
        json={"pinned": True},
        headers=mem_hdr,
    )
    assert pin_resp.status_code == 200 and pin_resp.json()["pinned"] is True
    listed_pinned = mem_cli.get(f"/api/v1/challenges/{ch_a}/notes").json()["items"]
    assert listed_pinned[0]["id"] == n1_id and listed_pinned[0]["pinned"] is True

    unpin_resp = mem_cli.patch(
        f"/api/v1/challenges/{ch_a}/notes/{n1_id}",
        json={"pinned": False},
        headers=mem_hdr,
    )
    assert unpin_resp.status_code == 200 and unpin_resp.json()["pinned"] is False

    # 10, 13, 15: Edit Note title & Markdown formatting; verify scrubbing in response & DB
    md_updated = (
        "## Updated Analysis\n"
        "1. First bullet\n"
        "2. Second bullet\n\n"
        f"Leak check: picoCTF{{{sec_note_patch}}}\n"
        "```hex\n89 50 4e 47\n```"
    )
    edit_resp = mem_cli.patch(
        f"/api/v1/challenges/{ch_a}/notes/{n1_id}",
        json={"title": "Updated Note Title", "content_markdown": md_updated, "pinned": True},
        headers=mem_hdr,
    )
    assert edit_resp.status_code == 200
    edited = edit_resp.json()
    assert edited["title"] == "Updated Note Title"
    assert edited["pinned"] is True
    assert "## Updated Analysis\n1. First bullet\n2. Second bullet" in edited["content_markdown"]
    assert "```hex\n89 50 4e 47\n```" in edited["content_markdown"]
    _assert_secret_absent(edited, sec_note_patch, "PATCH /notes response")

    with app.state.session_factory() as db:
        raw_note = db.get(Note, uuid.UUID(n1_id))
        assert raw_note is not None
        for tok in (sec_note_create, sec_note_custom, sec_note_patch):
            _assert_secret_absent(raw_note.title, tok, "DB Note.title")
            _assert_secret_absent(raw_note.content_markdown, tok, "DB Note.content_markdown")

    # 14: Cross-challenge and cross-user Note manipulation rejected
    assert (
        mem_cli.patch(
            f"/api/v1/challenges/{ch_b}/notes/{n1_id}",
            json={"title": "WrongCh"},
            headers=mem_hdr,
        ).status_code
        == 404
    )
    assert (
        mem_cli.delete(f"/api/v1/challenges/{ch_b}/notes/{n1_id}", headers=mem_hdr).status_code
        == 404
    )

    adm_note_id = str(
        adm_cli.post(
            f"/api/v1/challenges/{adm_ch}/notes",
            json={"title": "AdminPrivateNote", "content_markdown": "Secret"},
            headers=adm_hdr,
        ).json()["id"]
    )
    assert (
        mem_cli.patch(
            f"/api/v1/challenges/{adm_ch}/notes/{adm_note_id}",
            json={"pinned": True},
            headers=mem_hdr,
        ).status_code
        == 403
    )
    assert (
        mem_cli.delete(
            f"/api/v1/challenges/{adm_ch}/notes/{adm_note_id}", headers=mem_hdr
        ).status_code
        == 403
    )

    # 11: Delete Note removes only that Note, preserving Findings, Flags, and other Notes
    del_n1 = mem_cli.delete(f"/api/v1/challenges/{ch_a}/notes/{n1_id}", headers=mem_hdr)
    assert del_n1.status_code == 200 and del_n1.json()["deleted"] is True
    rem_notes = mem_cli.get(f"/api/v1/challenges/{ch_a}/notes").json()["items"]
    assert [n["id"] for n in rem_notes] == [n2_id]
    assert any(
        fd["id"] == keep_fd_id
        for fd in mem_cli.get(f"/api/v1/challenges/{ch_a}/findings").json()["items"]
    )
    assert any(
        fg["id"] == keep_fl_id
        for fg in mem_cli.get(f"/api/v1/challenges/{ch_a}/flags").json()["items"]
    )


def test_p1_3c_flag_candidate_lifecycle_vault_encryption_dedup_and_reveal_audit(
    app: Any,
    admin_client: tuple[TestClient, str],
    member_client: tuple[TestClient, str],
) -> None:
    """Covers P1-3C scenarios 16-21, 25-26: manual candidate/confirmed creation, confirm/reject transitions, reveal RBAC + audit/timeline, HMAC dedup, and MultiFernet encryption at rest."""
    adm_cli, adm_csrf = admin_client
    mem_cli, mem_csrf = member_client
    mem_hdr = {"X-CSRF-Token": mem_csrf}
    adm_hdr = {"X-CSRF-Token": adm_csrf}

    cand_body_1 = "p13c_manual_cand_5501"
    cand_body_2 = "p13c_reject_cand_5502"
    conf_body_3 = "p13c_direct_conf_5503"
    adm_body_4 = "p13c_admin_priv_5504"

    ch_id = _create_challenge(mem_cli, mem_csrf, title="P13CFlagVault")
    ch_other = _create_challenge(mem_cli, mem_csrf, title="P13COtherChallenge")
    adm_ch = _create_challenge(adm_cli, adm_csrf, title="P13CAdminVault")

    # 16: Create a manual Candidate (challenge remains 'new', NOT marked solved)
    c1_resp = mem_cli.post(
        f"/api/v1/challenges/{ch_id}/flags",
        json={
            "value": f"CTF{{{cand_body_1}}}",
            "status": "candidate",
            "mark_challenge_solved": False,
        },
        headers=mem_hdr,
    )
    assert c1_resp.status_code == 201
    c1 = c1_resp.json()
    c1_id = str(c1["id"])
    assert c1["status"] == "candidate"
    assert c1["confirmed_at"] is None
    assert c1["value_masked"] == "CTF{***REDACTED***}"
    _assert_secret_absent(c1, cand_body_1, "POST candidate response")
    assert mem_cli.get(f"/api/v1/challenges/{ch_id}").json()["status"] == "new"

    # 25: HMAC deduplication returns same flag ID without creating duplicate rows
    dup_resp = mem_cli.post(
        f"/api/v1/challenges/{ch_id}/flags",
        json={
            "value": f"  CTF{{{cand_body_1}}}  ",
            "status": "candidate",
            "mark_challenge_solved": False,
        },
        headers=mem_hdr,
    )
    assert dup_resp.status_code == 201
    assert str(dup_resp.json()["id"]) == c1_id
    assert len(mem_cli.get(f"/api/v1/challenges/{ch_id}/flags").json()["items"]) == 1

    # 19: Create a second candidate and Reject it; verify rejected candidate is not treated as confirmed
    c2_id = str(
        mem_cli.post(
            f"/api/v1/challenges/{ch_id}/flags",
            json={
                "value": f"CTF{{{cand_body_2}}}",
                "status": "candidate",
                "mark_challenge_solved": False,
            },
            headers=mem_hdr,
        ).json()["id"]
    )
    rej_resp = mem_cli.patch(
        f"/api/v1/challenges/{ch_id}/flags/{c2_id}",
        json={"status": "rejected", "mark_challenge_solved": False},
        headers=mem_hdr,
    )
    assert rej_resp.status_code == 200
    assert rej_resp.json()["status"] == "rejected"
    assert rej_resp.json()["confirmed_at"] is None
    assert mem_cli.get(f"/api/v1/challenges/{ch_id}").json()["status"] == "new"

    # Submitting an already-rejected candidate again via POST does not silently confirm it without explicit restore/PATCH
    repost_rej = mem_cli.post(
        f"/api/v1/challenges/{ch_id}/flags",
        json={
            "value": f"CTF{{{cand_body_2}}}",
            "status": "confirmed",
            "mark_challenge_solved": True,
        },
        headers=mem_hdr,
    )
    assert repost_rej.status_code == 201
    assert repost_rej.json()["status"] == "rejected"
    assert mem_cli.get(f"/api/v1/challenges/{ch_id}").json()["status"] == "new"

    # 18: Confirm candidate c1 via PATCH -> transitions to confirmed & marks challenge solved
    conf_c1 = mem_cli.patch(
        f"/api/v1/challenges/{ch_id}/flags/{c1_id}",
        json={"status": "confirmed", "mark_challenge_solved": True},
        headers=mem_hdr,
    )
    assert conf_c1.status_code == 200
    assert conf_c1.json()["status"] == "confirmed"
    assert conf_c1.json()["confirmed_at"] is not None
    assert mem_cli.get(f"/api/v1/challenges/{ch_id}").json()["status"] == "solved"

    # 17: Create a manual Confirmed flag directly on ch_other
    c3_resp = mem_cli.post(
        f"/api/v1/challenges/{ch_other}/flags",
        json={
            "value": f"CTF{{{conf_body_3}}}",
            "status": "confirmed",
            "mark_challenge_solved": True,
        },
        headers=mem_hdr,
    )
    assert c3_resp.status_code == 201
    c3_id = str(c3_resp.json()["id"])
    assert c3_resp.json()["status"] == "confirmed"
    assert mem_cli.get(f"/api/v1/challenges/{ch_other}").json()["status"] == "solved"

    # 20: Reveal requires authentication and challenge ownership; cross-challenge rejected
    adm_flag_id = str(
        adm_cli.post(
            f"/api/v1/challenges/{adm_ch}/flags",
            json={"value": f"CTF{{{adm_body_4}}}", "status": "confirmed", "mark_challenge_solved": True},
            headers=adm_hdr,
        ).json()["id"]
    )
    with TestClient(app) as anon:
        assert anon.get(f"/api/v1/challenges/{ch_id}/flags/{c1_id}/reveal").status_code == 401
    assert mem_cli.get(f"/api/v1/challenges/{adm_ch}/flags/{adm_flag_id}/reveal").status_code == 403
    assert mem_cli.get(f"/api/v1/challenges/{ch_other}/flags/{c1_id}/reveal").status_code == 404

    # 21 & 26: Authorized reveal decrypts MultiFernet ciphertext, sets no-store, and records safe audit + timeline without plaintext leaks
    rev = mem_cli.get(f"/api/v1/challenges/{ch_id}/flags/{c1_id}/reveal")
    assert rev.status_code == 200
    assert rev.headers.get("cache-control") == "no-store"
    assert rev.json()["value"] == f"CTF{{{cand_body_1}}}"

    tml = mem_cli.get(f"/api/v1/challenges/{ch_id}/timeline").json()["items"]
    rev_events = [e for e in tml if e["event_type"] == "flag.revealed"]
    assert len(rev_events) == 1
    _assert_secret_absent(rev_events, cand_body_1, "flag.revealed timeline event")

    cipher = VaultCipher(app.state.settings.encryption_keys, app.state.settings.secret_key)
    with app.state.session_factory() as db:
        raw_flag = db.get(Flag, uuid.UUID(c1_id))
        assert raw_flag is not None
        _assert_secret_absent(raw_flag.value_encrypted, cand_body_1, "DB Flag.value_encrypted")
        assert cipher.decrypt(raw_flag.value_encrypted) == f"CTF{{{cand_body_1}}}"
        rev_audits = db.scalars(
            select(AuditLog).where(
                AuditLog.action == "flag.revealed",
                AuditLog.target_id == c1_id,
            )
        ).all()
        assert len(rev_audits) == 1
        _assert_secret_absent(rev_audits[0].metadata_json, cand_body_1, "flag.revealed audit log")
        assert db.get(Flag, uuid.UUID(c3_id)) is not None


def test_p1_3d_retroactive_regex_audit_timeline_integrity_and_frontend_invariants(
    app: Any,
    member_client: tuple[TestClient, str],
) -> None:
    """Covers P1-3D (§7 & scenarios 22-24, 27-30): retroactive regex scrubbing on update/delete timeline & audit logs, no browser storage of flags, and full Finding/Note/Flag UI wiring."""
    mem_cli, mem_csrf = member_client
    mem_hdr = {"X-CSRF-Token": mem_csrf}

    retro_secret = "9090CAFE1234"
    ch_id = _create_challenge(mem_cli, mem_csrf, title="P13DRetroactiveAudit")

    # Create Finding and Note before custom regex is configured
    fd_id = str(
        mem_cli.post(
            f"/api/v1/challenges/{ch_id}/findings",
            json={"title": f"Token RETRO-{retro_secret}", "content": "Initial"},
            headers=mem_hdr,
        ).json()["id"]
    )
    nt_id = str(
        mem_cli.post(
            f"/api/v1/challenges/{ch_id}/notes",
            json={"title": f"Note RETRO-{retro_secret}", "content_markdown": "Initial"},
            headers=mem_hdr,
        ).json()["id"]
    )

    # Configure custom flag_format_regex via PATCH /challenges/{id} (P1-1A)
    up_ch = mem_cli.patch(
        f"/api/v1/challenges/{ch_id}",
        json={"flag_format_regex": r"RETRO-[0-9A-F]{12}"},
        headers=mem_hdr,
    )
    assert up_ch.status_code == 200

    # Updating only content/pinned re-scrubs stored title & timeline summary against new regex!
    p_fd = mem_cli.patch(
        f"/api/v1/challenges/{ch_id}/findings/{fd_id}",
        json={"content": "Updated finding body"},
        headers=mem_hdr,
    )
    assert p_fd.status_code == 200
    _assert_secret_absent(p_fd.json(), retro_secret, "retroactive PATCH finding response")

    p_nt = mem_cli.patch(
        f"/api/v1/challenges/{ch_id}/notes/{nt_id}",
        json={"pinned": True},
        headers=mem_hdr,
    )
    assert p_nt.status_code == 200
    _assert_secret_absent(p_nt.json(), retro_secret, "retroactive PATCH note response")

    assert mem_cli.delete(f"/api/v1/challenges/{ch_id}/findings/{fd_id}", headers=mem_hdr).status_code == 200
    assert mem_cli.delete(f"/api/v1/challenges/{ch_id}/notes/{nt_id}", headers=mem_hdr).status_code == 200

    # Verify post-regex timeline events (finding.updated, finding.deleted, note.updated, note.deleted) never contain retro_secret
    tml = mem_cli.get(f"/api/v1/challenges/{ch_id}/timeline").json()["items"]
    guarded_events = [
        e
        for e in tml
        if e["event_type"]
        in ("finding.updated", "finding.deleted", "note.updated", "note.deleted")
    ]
    assert len(guarded_events) == 4
    _assert_secret_absent(guarded_events, retro_secret, "timeline update/delete summaries")

    with app.state.session_factory() as db:
        audits = db.scalars(
            select(AuditLog).where(
                AuditLog.action.in_(
                    ("finding.updated", "finding.deleted", "note.updated", "note.deleted")
                )
            )
        ).all()
        assert len(audits) >= 4
        for aud in audits:
            _assert_secret_absent(aud.metadata_json, retro_secret, "audit metadata_json")

    # Verify frontend source wiring & zero browser storage persistence of revealed flags
    repo_root = Path(__file__).resolve().parents[3]
    ws_src = (
        repo_root / "frontend/src/features/challenges/ChallengeWorkspaceView.tsx"
    ).read_text(encoding="utf-8")
    ev_src = (
        repo_root / "frontend/src/features/challenges/evidenceLifecycleState.ts"
    ).read_text(encoding="utf-8")
    client_src = (repo_root / "frontend/src/api/client.ts").read_text(encoding="utf-8")

    for src in (ws_src, ev_src):
        assert "localStorage" not in src
        assert "sessionStorage" not in src
        assert "dangerouslySetInnerHTML" not in src

    for required_token in (
        "updateFinding:",
        "updateNote:",
        "deleteNote:",
        "updateFlagStatus:",
        "revealFlag:",
    ):
        assert required_token in client_src, f"Missing {required_token} in client.ts"

    # Ensure challenge hard deletion (P1-1B) was NOT introduced
    assert "deleteChallenge" not in client_src

    for ws_token in (
        "Save Finding",
        "Delete finding",
        "Save Note",
        "Delete note",
        "Save as Candidate",
        "Save as Confirmed",
        "Restore Candidate",
        "handleHideRevealedFlag",
        "clearRevealedFlagsState",
    ):
        assert ws_token in ws_src, f"Missing {ws_token} in ChallengeWorkspaceView.tsx"
