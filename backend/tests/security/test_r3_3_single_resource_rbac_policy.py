"""Phase 8 Batch R3.3 regression tests: Single-resource foreign-UUID 403 vs 404 policy matrix.

Covers:
- QA-C-06 & QA-J-03: Documented explicit HTTP 403 Forbidden (non-csrf_invalid, zero content
  disclosure) on foreign existing 122-bit UUIDv4 challenges & jobs vs HTTP 404 on nonexistent UUIDs,
  admin authorization parity, and uniform unauthenticated 401 parity.
"""

from __future__ import annotations

import hashlib
import uuid

from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.core.crypto import hash_password
from app.db.models import Job, JobArtifact, User


def test_r33_qa_c_06_and_qa_j_03_single_resource_rbac_matrix(
    app: FastAPI,
    admin_client: tuple[TestClient, str],
    member_client: tuple[TestClient, str],
) -> None:
    """Verify foreign existing UUID->403 (zero content leak), nonexistent->404, admin allowed, anon->401."""
    adm_cli, _adm_csrf = admin_client
    mem_cli, mem_csrf = member_client
    mem_hdr = {"X-CSRF-Token": mem_csrf}

    secret_title = "R33_FOREIGN_CHALLENGE_SECRET_TITLE"
    secret_tool = "strings"
    r_ch = mem_cli.post(
        "/api/v1/challenges",
        json={"title": secret_title, "category": "crypto", "description": "SECRET_DESC_R33"},
        headers=mem_hdr,
    )
    assert r_ch.status_code == 201, r_ch.text
    foreign_ch_id = str(r_ch.json()["id"])

    # Upload artifact & seed Job + JobArtifact under member's challenge
    art_bytes = b"R33_JOB_ARTIFACT_BYTES"
    art_sha = hashlib.sha256(art_bytes).hexdigest()
    art_rel = f"{art_sha[:2]}/{art_sha}"
    art_disk = app.state.settings.storage_dir / art_rel
    art_disk.parent.mkdir(parents=True, exist_ok=True)
    art_disk.write_bytes(art_bytes)

    with app.state.session_factory() as db:
        member_id = db.scalar(select(User.id).where(User.username == "member"))
        assert member_id is not None
        job = Job(
            challenge_id=uuid.UUID(foreign_ch_id),
            created_by=member_id,
            tool_id=secret_tool,
            worker_profile="offline",
            status="succeeded",
            exit_code=0,
        )
        db.add(job)
        db.flush()
        art = JobArtifact(
            job_id=job.id,
            challenge_id=uuid.UUID(foreign_ch_id),
            artifact_type="stdout",
            name="r33.stdout.txt",
            sha256=art_sha,
            size_bytes=len(art_bytes),
            storage_relpath=art_rel,
        )
        db.add(art)

        # Second unprivileged member
        mem2 = User(
            username="r33_other_member",
            email="r33other@ctfforge.local",
            password_hash=hash_password("OtherMember123!"),
            role="member",
            is_active=True,
        )
        db.add(mem2)
        db.commit()
        foreign_job_id = str(job.id)
        foreign_art_id = str(art.id)

    missing_ch_id = str(uuid.uuid4())
    missing_job_id = str(uuid.uuid4())
    missing_art_id = str(uuid.uuid4())

    with TestClient(app) as other_cli:
        login = other_cli.post(
            "/api/v1/auth/login",
            json={"username": "r33_other_member", "password": "OtherMember123!"},
        )
        assert login.status_code == 200
        other_hdr = {"X-CSRF-Token": str(login.json()["csrf_token"])}

        # 1) Challenge routes (QA-C-06): foreign -> 403 (no csrf_invalid & zero secret leak), missing -> 404
        challenge_checks = [
            ("GET", f"/api/v1/challenges/{foreign_ch_id}", f"/api/v1/challenges/{missing_ch_id}", None),
            ("PATCH", f"/api/v1/challenges/{foreign_ch_id}", f"/api/v1/challenges/{missing_ch_id}", {"title": "x"}),
            ("POST", f"/api/v1/challenges/{foreign_ch_id}/archive", f"/api/v1/challenges/{missing_ch_id}/archive", None),
            ("GET", f"/api/v1/challenges/{foreign_ch_id}/files", f"/api/v1/challenges/{missing_ch_id}/files", None),
            ("GET", f"/api/v1/challenges/{foreign_ch_id}/hints", f"/api/v1/challenges/{missing_ch_id}/hints", None),
            ("GET", f"/api/v1/challenges/{foreign_ch_id}/flags", f"/api/v1/challenges/{missing_ch_id}/flags", None),
            ("GET", f"/api/v1/challenges/{foreign_ch_id}/writeup", f"/api/v1/challenges/{missing_ch_id}/writeup", None),
        ]
        for method, f_url, m_url, body in challenge_checks:
            r_forbid = other_cli.request(method, f_url, json=body, headers=other_hdr)
            r_miss = other_cli.request(method, m_url, json=body, headers=other_hdr)
            assert r_forbid.status_code == 403, f"{method} {f_url}: {r_forbid.text}"
            assert r_forbid.json()["error"]["code"] != "csrf_invalid"
            assert secret_title not in r_forbid.text
            assert "SECRET_DESC_R33" not in r_forbid.text
            assert r_miss.status_code == 404, f"{method} {m_url}: {r_miss.text}"

        # 2) All 5 single-job routes (QA-J-03): foreign -> 403 (zero content leak), missing -> 404
        job_checks = [
            ("GET", f"/api/v1/jobs/{foreign_job_id}", f"/api/v1/jobs/{missing_job_id}"),
            (
                "GET",
                f"/api/v1/jobs/{foreign_job_id}/artifacts/{foreign_art_id}/download",
                f"/api/v1/jobs/{missing_job_id}/artifacts/{missing_art_id}/download",
            ),
            ("POST", f"/api/v1/jobs/{foreign_job_id}/cancel", f"/api/v1/jobs/{missing_job_id}/cancel"),
            ("POST", f"/api/v1/jobs/{foreign_job_id}/rerun", f"/api/v1/jobs/{missing_job_id}/rerun"),
            ("GET", f"/api/v1/jobs/{foreign_job_id}/stream", f"/api/v1/jobs/{missing_job_id}/stream"),
        ]
        for method, f_url, m_url in job_checks:
            r_forbid = other_cli.request(method, f_url, headers=other_hdr)
            r_miss = other_cli.request(method, m_url, headers=other_hdr)
            assert r_forbid.status_code == 403, f"{method} {f_url}: {r_forbid.text}"
            assert r_forbid.json()["error"]["code"] != "csrf_invalid"
            assert "r33.stdout.txt" not in r_forbid.text
            assert foreign_ch_id not in r_forbid.text
            assert r_miss.status_code == 404, f"{method} {m_url}: {r_miss.text}"

    # 3) Admin retains access to foreign member resources
    assert adm_cli.get(f"/api/v1/challenges/{foreign_ch_id}").status_code == 200
    assert adm_cli.get(f"/api/v1/jobs/{foreign_job_id}").status_code == 200

    # 4) Unauthenticated caller gets uniform 401 on BOTH foreign and missing UUIDs
    with TestClient(app) as anon:
        for url in (
            f"/api/v1/challenges/{foreign_ch_id}",
            f"/api/v1/challenges/{missing_ch_id}",
            f"/api/v1/jobs/{foreign_job_id}",
            f"/api/v1/jobs/{missing_job_id}",
        ):
            assert anon.get(url).status_code == 401
