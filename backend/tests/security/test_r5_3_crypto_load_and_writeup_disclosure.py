"""Phase 8 Wave R5 (Batch R5.3) regression tests for NEW-AUDIT-02 & QA-K-01:
- NEW-AUDIT-02: GET /api/v1/crypto/challenges/{challenge_id}/files/{file_id}/load enforces
  Cache-Control: no-store across 2xx/4xx responses, redacts default & custom (brace and
  non-brace) flag tokens in returned filename metadata, and emits scrubbed crypto.file_loaded
  AuditLog entries with accurate owner/admin actor attribution.
- QA-K-01: Explicit plaintext database storage disclosure for writeups in ChallengeWorkspaceView,
  ReportsView, and docs/SECURITY.md.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
import uuid

from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.db.models import AuditLog, ChallengeFile, User


def test_r53_new_audit_02_crypto_file_load_nostore_filename_redaction_and_audit_log(
    app: FastAPI,
    admin_client: tuple[TestClient, str],
    member_client: tuple[TestClient, str],
) -> None:
    """NEW-AUDIT-02: Crypto Lab file load enforces no-store, custom-regex filename redaction, and scrubbed AuditLog."""
    adm_cli, adm_csrf = admin_client
    mem_cli, mem_csrf = member_client
    adm_hdr = {"X-CSRF-Token": adm_csrf}
    mem_hdr = {"X-CSRF-Token": mem_csrf}

    brace_secret = "R53_BRACE_FNAME_SECRET_7711"
    nonbrace_secret = "88CCDD4455"
    def_secret = "R53_DEFAULT_FNAME_SECRET_9922"

    # 1. Challenge with non-brace custom flag regex + legacy DB filename containing custom & default flags
    ch_nonbrace = mem_cli.post(
        "/api/v1/challenges",
        json={
            "title": "R53CryptoLoadNonBrace",
            "category": "crypto",
            "flag_format_regex": r"CRYPT-[0-9A-F]{10}-KEY",
        },
        headers=mem_hdr,
    )
    assert ch_nonbrace.status_code == 201
    cid_nb = str(ch_nonbrace.json()["id"])

    up_nb = mem_cli.post(
        f"/api/v1/challenges/{cid_nb}/files",
        files={"file": ("clean_initial.bin", b"CIPHERTEXT_SAMPLE_BYTES_01", "application/octet-stream")},
        headers=mem_hdr,
    )
    assert up_nb.status_code == 201
    fid_nb = str(up_nb.json()["id"])

    # Simulate legacy ChallengeFile stored before custom regex was configured
    with app.state.session_factory() as db:
        cf_nb = db.get(ChallengeFile, uuid.UUID(fid_nb))
        assert cf_nb is not None
        cf_nb.original_filename = f"dump_CRYPT-{nonbrace_secret}-KEY_and_CTF{{{def_secret}}}.bin"
        db.commit()

    # 2. Challenge with brace custom flag regex owned by admin (for RBAC 403 check as well)
    ch_adm = adm_cli.post(
        "/api/v1/challenges",
        json={
            "title": "R53AdminCryptoLoadBrace",
            "category": "crypto",
            "flag_format_regex": r"R53C\{[A-Z0-9_]+\}",
        },
        headers=adm_hdr,
    )
    assert ch_adm.status_code == 201
    cid_adm = str(ch_adm.json()["id"])

    up_adm = adm_cli.post(
        f"/api/v1/challenges/{cid_adm}/files",
        files={
            "file": (
                f"artifact_R53C{{{brace_secret}}}.txt",
                b"ADMIN_CIPHER_PAYLOAD",
                "text/plain",
            )
        },
        headers=adm_hdr,
    )
    assert up_adm.status_code == 201
    fid_adm = str(up_adm.json()["id"])

    # Unauthenticated -> 401 with Cache-Control: no-store and 0 audit rows
    with TestClient(app) as anon:
        r_401 = anon.get(f"/api/v1/crypto/challenges/{cid_nb}/files/{fid_nb}/load")
        assert r_401.status_code == 401
        assert r_401.headers.get("Cache-Control") == "no-store"

    # Foreign challenge -> 403 with Cache-Control: no-store and 0 audit rows
    r_403 = mem_cli.get(f"/api/v1/crypto/challenges/{cid_adm}/files/{fid_adm}/load")
    assert r_403.status_code == 403
    assert r_403.headers.get("Cache-Control") == "no-store"

    # Missing file -> 404 with Cache-Control: no-store and 0 audit rows
    missing_fid = str(uuid.uuid4())
    r_404 = mem_cli.get(f"/api/v1/crypto/challenges/{cid_nb}/files/{missing_fid}/load")
    assert r_404.status_code == 404
    assert r_404.headers.get("Cache-Control") == "no-store"

    with app.state.session_factory() as db:
        pre_audits = db.scalars(
            select(AuditLog).where(AuditLog.action == "crypto.file_loaded")
        ).all()
        assert pre_audits == []
        member_id = db.scalar(select(User.id).where(User.username == "member"))
        admin_id = db.scalar(select(User.id).where(User.username == "admin"))
        assert member_id is not None and admin_id is not None

    # Owner load -> 200, Cache-Control: no-store, custom + default filename redacted, raw cipher bytes intact
    r_mem_ok = mem_cli.get(f"/api/v1/crypto/challenges/{cid_nb}/files/{fid_nb}/load")
    assert r_mem_ok.status_code == 200
    assert r_mem_ok.headers.get("Cache-Control") == "no-store"
    body_mem = r_mem_ok.json()
    assert nonbrace_secret not in body_mem["filename"]
    assert def_secret not in body_mem["filename"]
    assert nonbrace_secret not in r_mem_ok.text
    assert def_secret not in r_mem_ok.text
    assert body_mem["utf8_text"] == "CIPHERTEXT_SAMPLE_BYTES_01"
    assert body_mem["loaded_bytes"] == len(b"CIPHERTEXT_SAMPLE_BYTES_01")

    # Admin cross-user load on member's challenge + admin load on brace-regex challenge -> both audited & redacted
    r_adm_cross = adm_cli.get(f"/api/v1/crypto/challenges/{cid_nb}/files/{fid_nb}/load")
    assert r_adm_cross.status_code == 200
    assert r_adm_cross.headers.get("Cache-Control") == "no-store"
    assert nonbrace_secret not in r_adm_cross.text

    r_adm_own = adm_cli.get(f"/api/v1/crypto/challenges/{cid_adm}/files/{fid_adm}/load")
    assert r_adm_own.status_code == 200
    assert r_adm_own.headers.get("Cache-Control") == "no-store"
    assert brace_secret not in r_adm_own.json()["filename"]
    assert brace_secret not in r_adm_own.text

    with app.state.session_factory() as db:
        audits = db.scalars(
            select(AuditLog)
            .where(AuditLog.action == "crypto.file_loaded")
            .order_by(AuditLog.created_at.asc(), AuditLog.id.asc())
        ).all()
        assert len(audits) == 3
        assert audits[0].actor_user_id == member_id
        assert audits[0].target_type == "challenge_file"
        assert audits[0].target_id == fid_nb
        assert audits[0].metadata_json["challenge_id"] == cid_nb
        assert audits[0].metadata_json["loaded_bytes"] == len(b"CIPHERTEXT_SAMPLE_BYTES_01")

        assert audits[1].actor_user_id == admin_id
        assert audits[1].target_id == fid_nb

        assert audits[2].actor_user_id == admin_id
        assert audits[2].target_id == fid_adm

        dumped_meta = json.dumps([a.metadata_json for a in audits], default=str)
        for secret in (brace_secret, nonbrace_secret, def_secret):
            assert secret not in dumped_meta


def test_r53_qa_k_01_plaintext_writeup_storage_disclosed_in_ui_and_security_md() -> None:
    """QA-K-01: Plaintext database storage of writeups is explicitly disclosed in Workspace UI, Reports UI, and SECURITY.md."""
    repo_root = Path(__file__).resolve().parents[3]
    ws_src = (
        repo_root / "frontend" / "src" / "features" / "challenges" / "ChallengeWorkspaceView.tsx"
    ).read_text(encoding="utf-8")
    rep_src = (
        repo_root / "frontend" / "src" / "features" / "reports" / "ReportsView.tsx"
    ).read_text(encoding="utf-8")
    sec_md = (repo_root / "docs" / "SECURITY.md").read_text(encoding="utf-8")

    assert "Plaintext Database Storage Disclosure:" in ws_src
    assert "unredacted in plaintext in the database" in ws_src
    assert "Cache-Control: no-store" in ws_src

    assert "unredacted in plaintext in the database" in rep_src

    assert "## 5. Plaintext Writeup Narrative Storage & Redacted Export Policy (`QA-K-01` / `QA-K-02`)" in sec_md
    assert "unredacted in plaintext in the database" in sec_md
    assert "Cache-Control: no-store" in sec_md
