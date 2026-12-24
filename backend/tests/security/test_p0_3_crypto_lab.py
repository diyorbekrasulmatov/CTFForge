"""P0-3 regression tests: Crypto Lab state isolation, universal result-saving controls, vaulting, and scrubbing."""

from __future__ import annotations

import codecs
import json
from pathlib import Path
from typing import Any
import uuid

from fastapi.testclient import TestClient
from sqlalchemy import select

from app.db.models import AuditLog, Finding, Flag, Note, TimelineEvent


def _assert_secret_absent(container: Any, secret: str, context: str) -> None:
    """Ensure synthetic secret token never appears in serialized output without printing raw secret on failure."""
    serialized = container if isinstance(container, str) else json.dumps(container, default=str)
    if secret in serialized:
        raise AssertionError(f"Plaintext secret leaked in {context}")


def _create_challenge_with_file(
    cli: TestClient,
    csrf: str,
    *,
    title: str,
    content: bytes,
    filename: str = "cipher.bin",
    flag_format_regex: str | None = None,
) -> tuple[str, str]:
    body: dict[str, Any] = {"title": title, "category": "crypto"}
    if flag_format_regex is not None:
        body["flag_format_regex"] = flag_format_regex
    ch_resp = cli.post("/api/v1/challenges", json=body, headers={"X-CSRF-Token": csrf})
    assert ch_resp.status_code == 201
    ch_id = str(ch_resp.json()["id"])

    up_resp = cli.post(
        f"/api/v1/challenges/{ch_id}/files",
        files={"file": (filename, content, "application/octet-stream")},
        headers={"X-CSRF-Token": csrf},
    )
    assert up_resp.status_code == 201
    return ch_id, str(up_resp.json()["id"])


def test_p0_3_classical_solver_to_finding_and_note_server_side_flag_scrubbing_and_attribution(
    app: Any,
    member_client: tuple[TestClient, str],
) -> None:
    """Classical solver output with default + custom flags is scrubbed on Finding & Note save with exact attribution."""
    cli, csrf = member_client
    hdr = {"X-CSRF-Token": csrf}

    sec_default = "crypto_classical_def_secret_4101"
    sec_custom = "99AABB1122"
    plaintext_msg = (
        f"Decoded transmission: primary CTF{{{sec_default}}} "
        f"and custom CRYPT-{sec_custom}-KEY verified."
    )
    rot13_ciphertext = codecs.encode(plaintext_msg, "rot_13").encode("utf-8")

    ch_id, file_id = _create_challenge_with_file(
        cli,
        csrf,
        title="P03ClassicalScrubAndAttribution",
        content=rot13_ciphertext,
        filename="cipher_rot13.txt",
        flag_format_regex=r"CRYPT-[0-9A-F]{10}-KEY",
    )

    # Load challenge artifact via Crypto Lab endpoint
    load_resp = cli.get(f"/api/v1/crypto/challenges/{ch_id}/files/{file_id}/load")
    assert load_resp.status_code == 200
    loaded = load_resp.json()
    assert loaded["challenge_id"] == ch_id
    assert loaded["file_id"] == file_id
    assert loaded["filename"] == "cipher_rot13.txt"

    # Run Classical brute-force sweep on loaded artifact text
    solver_resp = cli.post(
        "/api/v1/crypto/classical",
        json={
            "cipher": "caesar",
            "mode": "bruteforce",
            "text": loaded["utf8_text"],
            "params": {},
        },
        headers=hdr,
    )
    assert solver_resp.status_code == 200
    solver_data = solver_resp.json()
    best_output = str(solver_data["output"])
    assert sec_default in best_output and sec_custom in best_output

    # Promote Classical result to Finding (simulating CryptoLabView Save Finding without pre-matched flags)
    fd_resp = cli.post(
        f"/api/v1/challenges/{ch_id}/findings",
        json={
            "title": f"Classical Cipher (caesar / bruteforce) {best_output[:48]}",
            "category": "crypto",
            "severity": "info",
            "confidence": "hypothesis",
            "content": f"Explanation: {solver_data['explanation']}\n\nOutput:\n{best_output}",
            "file_id": file_id,
            "evidence_json": {
                "solver": "classical",
                "source_filename": "cipher_rot13.txt",
                "cipher": "caesar",
                "mode": "bruteforce",
                "raw_preview": best_output,
            },
        },
        headers=hdr,
    )
    assert fd_resp.status_code == 201
    fd_json = fd_resp.json()
    assert fd_json["challenge_id"] == ch_id
    assert fd_json["file_id"] == file_id
    assert fd_json["category"] == "crypto"
    assert fd_json["evidence_json"]["solver"] == "classical"
    assert fd_json["evidence_json"]["source_filename"] == "cipher_rot13.txt"
    assert "CTF{***REDACTED***}" in fd_json["content"]
    assert "***REDACTED***" in fd_json["content"]

    # Promote Classical result to Note (simulating CryptoLabView Save Note Markdown format)
    note_md = (
        "## Classical Cipher: caesar (bruteforce)\n\n"
        "- **Solver Module:** `classical`\n"
        f"- **Source Artifact:** `cipher_rot13.txt` (`{file_id}`)\n"
        f"- Cipher: `caesar` (`bruteforce`)\n\n"
        f"### Output\n```text\n{best_output}\n```"
    )
    nt_resp = cli.post(
        f"/api/v1/challenges/{ch_id}/notes",
        json={
            "title": f"Classical Cipher: caesar ({best_output[:40]})",
            "content_markdown": note_md,
        },
        headers=hdr,
    )
    assert nt_resp.status_code == 201
    nt_json = nt_resp.json()
    assert nt_json["challenge_id"] == ch_id
    assert "## Classical Cipher: caesar (bruteforce)" in nt_json["content_markdown"]
    assert f"`cipher_rot13.txt` (`{file_id}`)" in nt_json["content_markdown"]
    assert "CTF{***REDACTED***}" in nt_json["content_markdown"]

    # Check API list endpoints and Dashboard summary never leak raw secrets
    findings_list = cli.get(f"/api/v1/challenges/{ch_id}/findings").json()
    notes_list = cli.get(f"/api/v1/challenges/{ch_id}/notes").json()
    dash = cli.get("/api/v1/dashboard/summary").json()

    for tok in (sec_default, sec_custom):
        _assert_secret_absent(fd_json, tok, "POST /findings response")
        _assert_secret_absent(nt_json, tok, "POST /notes response")
        _assert_secret_absent(findings_list, tok, "GET /findings response")
        _assert_secret_absent(notes_list, tok, "GET /notes response")
        _assert_secret_absent(dash, tok, "GET /dashboard/summary response")

    # Direct DB check on Finding, Note, TimelineEvent, and AuditLog
    with app.state.session_factory() as db:
        db_fd = db.get(Finding, uuid.UUID(fd_json["id"]))
        db_nt = db.get(Note, uuid.UUID(nt_json["id"]))
        assert db_fd is not None and db_nt is not None
        assert db_fd.file_id == uuid.UUID(file_id)

        timeline_rows = db.scalars(
            select(TimelineEvent).where(TimelineEvent.challenge_id == uuid.UUID(ch_id))
        ).all()
        audit_rows = db.scalars(select(AuditLog)).all()

        for tok in (sec_default, sec_custom):
            _assert_secret_absent(db_fd.title, tok, "DB Finding.title")
            _assert_secret_absent(db_fd.content, tok, "DB Finding.content")
            _assert_secret_absent(db_fd.evidence_json, tok, "DB Finding.evidence_json")
            _assert_secret_absent(db_nt.title, tok, "DB Note.title")
            _assert_secret_absent(db_nt.content_markdown, tok, "DB Note.content_markdown")
            for ev in timeline_rows:
                _assert_secret_absent(ev.summary, tok, "DB TimelineEvent.summary")
                _assert_secret_absent(ev.details_json, tok, "DB TimelineEvent.details_json")
            for au in audit_rows:
                _assert_secret_absent(au.metadata_json, tok, "DB AuditLog.metadata_json")


def test_p0_3_crypto_lab_flag_candidate_encrypted_vault_masking_dedup_and_reveal(
    app: Any,
    member_client: tuple[TestClient, str],
) -> None:
    """Save Flag Candidate encrypts via MultiFernet, masks ordinary responses, deduplicates via HMAC, and audits reveal."""
    cli, csrf = member_client
    hdr = {"X-CSRF-Token": csrf}

    vault_secret = "crypto_lab_vault_candidate_5202"
    candidate_flag = f"CTF{{{vault_secret}}}"

    ch_id, file_id = _create_challenge_with_file(
        cli,
        csrf,
        title="P03EncryptedVaultCandidate",
        content=b"\x13\x37\xca\xfe\xba\xbe",
        filename="xor_stream.bin",
    )

    # Save Flag Candidate using CryptoLabView's exact contract
    fl_resp = cli.post(
        f"/api/v1/challenges/{ch_id}/flags",
        json={
            "value": candidate_flag,
            "status": "candidate",
            "mark_challenge_solved": False,
            "source_type": "lab",
            "source_ref_id": file_id,
        },
        headers=hdr,
    )
    assert fl_resp.status_code == 201
    fl_json = fl_resp.json()
    flag_id = fl_json["id"]

    assert fl_json["challenge_id"] == ch_id
    assert fl_json["status"] == "candidate"
    assert fl_json["source_type"] == "lab"
    assert fl_json["source_ref_id"] == file_id
    assert "*" in fl_json["value_masked"]
    _assert_secret_absent(fl_json, vault_secret, "POST /flags masked response")

    # Challenge must remain 'investigating' (candidate save does not prematurely solve challenge)
    ch_detail = cli.get(f"/api/v1/challenges/{ch_id}").json()
    assert ch_detail["status"] == "investigating"
    assert ch_detail["status"] != "solved"
    _assert_secret_absent(ch_detail, vault_secret, "GET /challenges/{id}")

    # Repeat candidate save deduplicates via HMAC onto existing vault record
    dup_resp = cli.post(
        f"/api/v1/challenges/{ch_id}/flags",
        json={
            "value": candidate_flag,
            "status": "candidate",
            "mark_challenge_solved": False,
            "source_type": "lab",
            "source_ref_id": file_id,
        },
        headers=hdr,
    )
    assert dup_resp.status_code == 201
    assert dup_resp.json()["id"] == flag_id

    listed_flags = cli.get(f"/api/v1/challenges/{ch_id}/flags").json()
    assert len(listed_flags["items"]) == 1
    _assert_secret_absent(listed_flags, vault_secret, "GET /flags list")
    _assert_secret_absent(cli.get("/api/v1/dashboard/summary").json(), vault_secret, "Dashboard")

    # Verify encrypted storage at rest + masked timeline/audit logs
    with app.state.session_factory() as db:
        db_flag = db.get(Flag, uuid.UUID(flag_id))
        assert db_flag is not None
        assert db_flag.source_type == "lab"
        assert db_flag.source_ref_id == file_id
        _assert_secret_absent(db_flag.value_encrypted, vault_secret, "DB Flag.value_encrypted")
        _assert_secret_absent(db_flag.value_masked, vault_secret, "DB Flag.value_masked")
        assert app.state.vault_cipher.decrypt(db_flag.value_encrypted) == candidate_flag

        timeline_rows = db.scalars(
            select(TimelineEvent).where(TimelineEvent.challenge_id == uuid.UUID(ch_id))
        ).all()
        for ev in timeline_rows:
            _assert_secret_absent(ev.summary, vault_secret, "Flag TimelineEvent.summary")
            _assert_secret_absent(ev.details_json, vault_secret, "Flag TimelineEvent.details_json")

    # Audited explicit reveal returns decrypted candidate and records flag.revealed
    rev_resp = cli.get(f"/api/v1/challenges/{ch_id}/flags/{flag_id}/reveal")
    assert rev_resp.status_code == 200
    assert rev_resp.json()["value"] == candidate_flag

    with app.state.session_factory() as db:
        reveal_audits = db.scalars(
            select(AuditLog).where(
                AuditLog.action == "flag.revealed",
                AuditLog.target_id == flag_id,
            )
        ).all()
        assert len(reveal_audits) == 1


def test_p0_3_unauthorized_and_cross_challenge_isolation_enforced(
    app: Any,
    admin_client: tuple[TestClient, str],
    member_client: tuple[TestClient, str],
) -> None:
    """Verify 401/403 RBAC and cross-challenge file_id / artifact-load isolation across Crypto Lab & save APIs."""
    adm_cli, adm_csrf = admin_client
    mem_cli, mem_csrf = member_client
    mem_hdr = {"X-CSRF-Token": mem_csrf}

    adm_ch, adm_file = _create_challenge_with_file(
        adm_cli,
        adm_csrf,
        title="P03AdminPrivateCrypto",
        content=b"admin_private_cipher_bytes",
        filename="admin_secret.bin",
    )
    mem_ch, mem_file = _create_challenge_with_file(
        mem_cli,
        mem_csrf,
        title="P03MemberOwnCrypto",
        content=b"member_cipher_bytes",
        filename="member.bin",
    )
    mem_ch_2, mem_file_2 = _create_challenge_with_file(
        mem_cli,
        mem_csrf,
        title="P03MemberSecondChallenge",
        content=b"second_challenge_bytes",
        filename="second.bin",
    )

    # Member cannot access Admin's challenge in Crypto Lab or save endpoints (403)
    assert (
        mem_cli.post(
            "/api/v1/crypto/autosolve",
            json={"text": "SGVsbG8=", "challenge_id": adm_ch, "max_depth": 2},
            headers=mem_hdr,
        ).status_code
        == 403
    )
    assert (
        mem_cli.get(f"/api/v1/crypto/challenges/{adm_ch}/files/{adm_file}/load").status_code == 403
    )
    assert (
        mem_cli.post(
            f"/api/v1/challenges/{adm_ch}/findings",
            json={"title": "Unauthorized", "category": "crypto", "content": "nope"},
            headers=mem_hdr,
        ).status_code
        == 403
    )
    assert (
        mem_cli.post(
            f"/api/v1/challenges/{adm_ch}/notes",
            json={"title": "Unauthorized", "content_markdown": "nope"},
            headers=mem_hdr,
        ).status_code
        == 403
    )
    assert (
        mem_cli.post(
            f"/api/v1/challenges/{adm_ch}/flags",
            json={"value": "CTF{unauth_6303}", "status": "candidate", "source_type": "lab"},
            headers=mem_hdr,
        ).status_code
        == 403
    )

    # Cross-challenge artifact attribution rejected even across two challenges owned by the same user
    assert (
        mem_cli.post(
            f"/api/v1/challenges/{mem_ch}/findings",
            json={
                "title": "Mismatched File Attribution",
                "category": "crypto",
                "content": "Cross-challenge file_id must fail",
                "file_id": mem_file_2,
            },
            headers=mem_hdr,
        ).status_code
        == 400
    )
    assert (
        mem_cli.get(f"/api/v1/crypto/challenges/{mem_ch}/files/{mem_file_2}/load").status_code
        == 404
    )

    # Unauthenticated client rejected with 401 across Crypto Lab and save APIs
    with TestClient(app) as anon:
        assert anon.get("/api/v1/crypto/catalog").status_code == 401
        assert anon.post("/api/v1/crypto/classical", json={"cipher": "caesar", "mode": "decrypt", "text": "abc"}).status_code == 401
        assert anon.post("/api/v1/crypto/autosolve", json={"text": "SGVsbG8="}).status_code == 401
        assert anon.get(f"/api/v1/crypto/challenges/{mem_ch}/files/{mem_file}/load").status_code == 401
        assert anon.post(f"/api/v1/challenges/{mem_ch}/findings", json={"title": "x", "content": "y"}).status_code == 401
        assert anon.post(f"/api/v1/challenges/{mem_ch}/notes", json={"title": "x", "content_markdown": "y"}).status_code == 401
        assert anon.post(f"/api/v1/challenges/{mem_ch}/flags", json={"value": "abc"}).status_code == 401


def test_p0_3_frontend_crypto_lab_isolation_and_universal_actions_wiring() -> None:
    """Verify CryptoLabView, CryptoResultActions, cryptoLabState, and API client wire all 8 tabs & guardrails."""
    repo_root = Path(__file__).resolve().parents[3]
    view_src = (
        repo_root / "frontend" / "src" / "features" / "labs" / "CryptoLabView.tsx"
    ).read_text(encoding="utf-8")
    actions_src = (
        repo_root / "frontend" / "src" / "features" / "labs" / "CryptoResultActions.tsx"
    ).read_text(encoding="utf-8")
    state_src = (
        repo_root / "frontend" / "src" / "features" / "labs" / "cryptoLabState.ts"
    ).read_text(encoding="utf-8")
    client_src = (repo_root / "frontend" / "src" / "api" / "client.ts").read_text(encoding="utf-8")

    # 1. Scoped solver slots across all Crypto Lab operations
    for solver_slot in (
        '"load_artifact"',
        'runScopedSolver("autosolve"',
        'runScopedSolver("recipe"',
        'runScopedSolver("classical"',
        'runScopedSolver("frequency"',
        'runScopedSolver("xor"',
        'runScopedSolver("symmetric"',
        'runScopedSolver("rsa"',
        'runScopedSolver("padding_oracle"',
        'runScopedSolver("hash"',
    ):
        assert solver_slot in view_src, f"Missing scoped solver slot {solver_slot} in CryptoLabView.tsx"

    # 2. CryptoResultActions wired across every applicable tab and sub-result
    for action_prefix in (
        "const autoPrefix = `auto:${cand.rank}`",
        "actionPrefix={`recipe:step:${s.step_index}`}",
        'actionPrefix="recipe:final"',
        'actionPrefix="classical:main"',
        "const candPrefix = `classical:cand:${idx}`",
        'actionPrefix="freq:main"',
        'actionPrefix="xor:direct"',
        "const candPrefix = `xor:cand:${idx}`",
        "const matchPrefix = `xor:match:${idx}`",
        'actionPrefix="sym:main"',
        'actionPrefix="rsa:main"',
        'actionPrefix="po:main"',
        'actionPrefix="hash:main"',
        "actionPrefix={`hash:digest:${alg}`}",
    ):
        assert action_prefix in view_src, f"Missing {action_prefix} in CryptoLabView.tsx"

    # 3. Statistical Frequency and Hash classification/digests must NOT expose Save Flag Candidate
    freq_block = view_src.split('actionPrefix="freq:main"', 1)[1].split("/>", 1)[0]
    hash_block = view_src.split('actionPrefix="hash:main"', 1)[1].split("/>", 1)[0]
    hash_digest_block = view_src.split("actionPrefix={`hash:digest:${alg}`}", 1)[1].split("/>", 1)[0]
    assert "onSaveFlagCandidate" not in freq_block, "Frequency stats must not fabricate Flag Candidate"
    assert "onSaveFlagCandidate" not in hash_block, "Hash ID/digests must not fabricate Flag Candidate"
    assert "onSaveFlagCandidate" not in hash_digest_block, "Individual digest must not fabricate Flag Candidate"

    # 4. Padding Oracle excludes untouched simulator demo text from Flag Candidate
    assert 'excludeLiteral: "CTFForge_Padding_Oracle_Sim"' in view_src

    # 5. Reusable CryptoResultActions & state helper contracts
    for required_action_label in (
        '"Use as Input"',
        '"Save Flag Candidate"',
        '"Vaulting..."',
        '"Save Finding"',
        '"Save Note"',
        '"Saving..."',
    ):
        assert required_action_label in actions_src, f"Missing {required_action_label} in CryptoResultActions.tsx"

    for required_helper in (
        "export class CryptoLabAsyncTracker",
        "export class CryptoActionGuard",
        "export async function executeCryptoSaveFinding",
        "export async function executeCryptoSaveNote",
        "export async function executeCryptoSaveFlagCandidate",
        "export function executeCryptoUseAsInput",
        'source_type: "lab"',
        "source_ref_id: op.fileId",
    ):
        assert required_helper in state_src, f"Missing {required_helper} in cryptoLabState.ts"

    assert "source_type?:" in client_src and "evidence_json?:" in client_src
