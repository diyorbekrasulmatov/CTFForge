"""P1-4 regression tests: Global Jobs History (P1-4A) and Complete Allowlisted Tool Parameters (P1-4B)."""

from __future__ import annotations

from datetime import datetime, timezone
import io
from pathlib import Path
import re
import struct
from typing import Any
import uuid

from fastapi.testclient import TestClient
from PIL import Image

from app.core.crypto import hash_password
from app.db.models import ChallengeFile, Job, User
from runner.registry.tools import TOOL_REGISTRY


def _create_challenge(
    cli: TestClient,
    csrf: str,
    title: str,
    *,
    flag_regex: str | None = None,
) -> str:
    payload: dict[str, Any] = {"title": title, "category": "forensics"}
    if flag_regex is not None:
        payload["flag_format_regex"] = flag_regex
    resp = cli.post(
        "/api/v1/challenges",
        json=payload,
        headers={"X-CSRF-Token": csrf},
    )
    assert resp.status_code == 201, resp.text
    return str(resp.json()["id"])


def _upload_sample(
    cli: TestClient,
    csrf: str,
    challenge_id: str,
    filename: str = "sample_artifact.bin",
    content: bytes = b"ELF_HEADER_SAMPLE_DATA_1234567890\nprintable_token_alpha\n",
) -> str:
    resp = cli.post(
        f"/api/v1/challenges/{challenge_id}/files",
        files={"file": (filename, content, "application/octet-stream")},
        headers={"X-CSRF-Token": csrf},
    )
    assert resp.status_code == 201, resp.text
    return str(resp.json()["id"])


def test_p1_4a_global_jobs_history_enrichment_rbac_and_isolation(
    app: Any,
    admin_client: tuple[TestClient, str],
    member_client: tuple[TestClient, str],
) -> None:
    """Verify multi-challenge global history, enriched challenge/file labels, RBAC isolation, detached file handling, and path/flag scrubbing."""
    adm_cli, adm_csrf = admin_client
    mem_cli, mem_csrf = member_client
    adm_hdr = {"X-CSRF-Token": adm_csrf}
    mem_hdr = {"X-CSRF-Token": mem_csrf}

    # Create a second regular member to verify strict member-to-member isolation as well
    with app.state.session_factory() as db:
        other_member = User(
            username="member_two",
            email="member_two@ctfforge.local",
            password_hash=hash_password("MemberTwoPass123!"),
            role="member",
            is_active=True,
        )
        db.add(other_member)
        db.commit()

    ch_mem_a = _create_challenge(
        mem_cli,
        mem_csrf,
        "Alpha Forensics Case",
        flag_regex=r"MYCTF\{[A-Za-z0-9_]+\}",
    )
    ch_mem_b = _create_challenge(mem_cli, mem_csrf, "Bravo Network Capture")
    ch_adm = _create_challenge(adm_cli, adm_csrf, "Admin Classified Investigation")

    file_mem_a = _upload_sample(
        mem_cli,
        mem_csrf,
        ch_mem_a,
        filename="evidence_alpha.bin",
        content=b"Header bytes MYCTF{top_secret_alpha_99} trailing printable strings\n",
    )
    file_mem_b = _upload_sample(
        mem_cli,
        mem_csrf,
        ch_mem_b,
        filename="removable_capture.bin",
        content=b"Bravo artifact payload for strings scan\n",
    )
    file_adm = _upload_sample(
        adm_cli,
        adm_csrf,
        ch_adm,
        filename="admin_vault.bin",
        content=b"Admin private binary payload\n",
    )

    # Submit jobs across challenges
    job_a_resp = mem_cli.post(
        f"/api/v1/challenges/{ch_mem_a}/jobs",
        json={"tool_id": "strings", "file_id": file_mem_a, "params": {"min_len": 4}},
        headers=mem_hdr,
    )
    assert job_a_resp.status_code == 201, job_a_resp.text
    job_a_id = str(job_a_resp.json()["id"])
    assert job_a_resp.json()["challenge_title"] == "Alpha Forensics Case"
    assert job_a_resp.json()["file_name"] == "evidence_alpha.bin"

    job_b_resp = mem_cli.post(
        f"/api/v1/challenges/{ch_mem_b}/jobs",
        json={"tool_id": "file", "file_id": file_mem_b, "params": {"brief": True}},
        headers=mem_hdr,
    )
    assert job_b_resp.status_code == 201, job_b_resp.text
    job_b_id = str(job_b_resp.json()["id"])

    job_adm_resp = adm_cli.post(
        f"/api/v1/challenges/{ch_adm}/jobs",
        json={"tool_id": "file", "file_id": file_adm, "params": {}},
        headers=adm_hdr,
    )
    assert job_adm_resp.status_code == 201, job_adm_resp.text
    job_adm_id = str(job_adm_resp.json()["id"])

    # Unauthenticated request must return 401
    with TestClient(app) as anon:
        unauth = anon.get("/api/v1/jobs")
        assert unauth.status_code == 401

    # Member sees ONLY their two jobs across ch_mem_a and ch_mem_b
    mem_list = mem_cli.get("/api/v1/jobs")
    assert mem_list.status_code == 200
    mem_body = mem_list.json()
    assert mem_body["meta"]["total"] == 2
    mem_ids = {item["id"] for item in mem_body["items"]}
    assert mem_ids == {job_a_id, job_b_id}
    assert job_adm_id not in mem_ids

    by_id = {item["id"]: item for item in mem_body["items"]}
    assert by_id[job_a_id]["challenge_title"] == "Alpha Forensics Case"
    assert by_id[job_a_id]["file_name"] == "evidence_alpha.bin"
    assert "MYCTF{top_secret_alpha_99}" not in by_id[job_a_id]["stdout_preview"]
    assert "***REDACTED***" in by_id[job_a_id]["stdout_preview"]

    # Ensure zero internal storage/workdir paths leak anywhere in response JSON
    raw_json_text = mem_list.text
    assert str(app.state.settings.storage_dir) not in raw_json_text
    assert str(app.state.settings.workdir_dir) not in raw_json_text
    assert "storage_relpath" not in raw_json_text

    # Member filtering by admin's challenge_id must return 0 items (never leak or error)
    mem_unauth_filter = mem_cli.get(f"/api/v1/jobs?challenge_id={ch_adm}")
    assert mem_unauth_filter.status_code == 200
    assert mem_unauth_filter.json()["items"] == []
    assert mem_unauth_filter.json()["meta"]["total"] == 0

    # Second member with zero challenges sees 0 jobs
    with TestClient(app) as mem2_cli:
        r_login = mem2_cli.post(
            "/api/v1/auth/login",
            json={"username": "member_two", "password": "MemberTwoPass123!"},
        )
        assert r_login.status_code == 200
        mem2_jobs = mem2_cli.get("/api/v1/jobs")
        assert mem2_jobs.status_code == 200
        assert mem2_jobs.json()["items"] == []
        assert mem2_jobs.json()["meta"]["total"] == 0
        # Direct detail access to member 1's job is forbidden
        assert mem2_cli.get(f"/api/v1/jobs/{job_a_id}").status_code == 403

    # Admin sees all 3 jobs across both member and admin challenges
    adm_list = adm_cli.get("/api/v1/jobs")
    assert adm_list.status_code == 200
    assert adm_list.json()["meta"]["total"] == 3
    assert {item["id"] for item in adm_list.json()["items"]} == {job_a_id, job_b_id, job_adm_id}

    # Deleting ChallengeFile detaches Job.file_id -> None while preserving Job in history with file_name=None
    del_resp = mem_cli.delete(
        f"/api/v1/challenges/{ch_mem_b}/files/{file_mem_b}",
        headers=mem_hdr,
    )
    assert del_resp.status_code == 200
    detail_b = mem_cli.get(f"/api/v1/jobs/{job_b_id}")
    assert detail_b.status_code == 200
    assert detail_b.json()["file_id"] is None
    assert detail_b.json()["file_name"] is None
    assert detail_b.json()["challenge_title"] == "Bravo Network Capture"

    # Even if DB row had a flag-like token inside original_filename, serialization scrubs it
    with app.state.session_factory() as db:
        cf_row = db.get(ChallengeFile, uuid.UUID(file_mem_a))
        assert cf_row is not None
        cf_row.original_filename = "leak_MYCTF{secret_in_filename}_dump.bin"
        db.commit()

    scrubbed_detail = mem_cli.get(f"/api/v1/jobs/{job_a_id}")
    assert scrubbed_detail.status_code == 200
    assert "MYCTF{secret_in_filename}" not in (scrubbed_detail.json()["file_name"] or "")
    assert "***REDACTED***" in (scrubbed_detail.json()["file_name"] or "")


def test_p1_4a_global_jobs_filters_bounded_pagination_and_stable_ordering(
    app: Any,
    member_client: tuple[TestClient, str],
) -> None:
    """Verify filtering by status, tool_id, and challenge_id, filter validation, bounded pagination, and deterministic tie-broken ordering."""
    mem_cli, mem_csrf = member_client
    ch_1 = _create_challenge(mem_cli, mem_csrf, "Filter Challenge One")
    ch_2 = _create_challenge(mem_cli, mem_csrf, "Filter Challenge Two")
    f_1 = _upload_sample(mem_cli, mem_csrf, ch_1, filename="one.bin")
    f_2 = _upload_sample(mem_cli, mem_csrf, ch_2, filename="two.pcap")

    fixed_ts = datetime(2026, 5, 10, 12, 0, 0, tzinfo=timezone.utc)
    newer_ts = datetime(2026, 5, 10, 12, 5, 0, tzinfo=timezone.utc)

    # Insert synthetic jobs with identical timestamps and varied statuses/tools to prove tie-broken ordering
    tied_uuids = sorted(
        [
            uuid.UUID("00000000-0000-4000-8000-000000000001"),
            uuid.UUID("00000000-0000-4000-8000-000000000002"),
            uuid.UUID("00000000-0000-4000-8000-000000000003"),
            uuid.UUID("00000000-0000-4000-8000-000000000004"),
        ],
        reverse=True,
    )
    newest_id = uuid.UUID("00000000-0000-4000-8000-000000000099")

    with app.state.session_factory() as db:
        owner = db.query(User).filter(User.username == "member").one()
        specs = [
            (newest_id, uuid.UUID(ch_1), uuid.UUID(f_1), "running", "binwalk", newer_ts),
            (tied_uuids[0], uuid.UUID(ch_1), uuid.UUID(f_1), "succeeded", "file", fixed_ts),
            (tied_uuids[1], uuid.UUID(ch_1), uuid.UUID(f_1), "failed", "strings", fixed_ts),
            (tied_uuids[2], uuid.UUID(ch_2), uuid.UUID(f_2), "cancelled", "tshark", fixed_ts),
            (tied_uuids[3], uuid.UUID(ch_2), uuid.UUID(f_2), "queued", "exiftool", fixed_ts),
        ]
        for jid, cid, fid, st, tid, ts in specs:
            db.add(
                Job(
                    id=jid,
                    challenge_id=cid,
                    file_id=fid,
                    created_by=owner.id,
                    tool_id=tid,
                    worker_profile="offline",
                    status=st,
                    params_json={},
                    equivalent_cli=f"/usr/bin/{tid} ./target_artifact",
                    created_at=ts,
                    started_at=ts if st != "queued" else None,
                    finished_at=ts if st in {"succeeded", "failed", "cancelled"} else None,
                )
            )
        db.commit()

    expected_order = [str(newest_id), *[str(u) for u in tied_uuids]]

    # Walk pages of size 2 and verify exact deterministic order without overlap or skips
    p1 = mem_cli.get("/api/v1/jobs?limit=2&offset=0")
    p2 = mem_cli.get("/api/v1/jobs?limit=2&offset=2")
    p3 = mem_cli.get("/api/v1/jobs?limit=2&offset=4")
    assert p1.status_code == 200 and p2.status_code == 200 and p3.status_code == 200
    assert p1.json()["meta"] == {"total": 5, "limit": 2, "offset": 0}
    collected = [
        *[x["id"] for x in p1.json()["items"]],
        *[x["id"] for x in p2.json()["items"]],
        *[x["id"] for x in p3.json()["items"]],
    ]
    assert collected == expected_order

    # Filter by status
    running_only = mem_cli.get("/api/v1/jobs?status=running")
    assert running_only.status_code == 200
    assert [x["id"] for x in running_only.json()["items"]] == [str(newest_id)]
    assert running_only.json()["meta"]["total"] == 1

    # Filter by tool_id
    tshark_only = mem_cli.get("/api/v1/jobs?tool_id=tshark")
    assert tshark_only.status_code == 200
    assert [x["id"] for x in tshark_only.json()["items"]] == [str(tied_uuids[2])]
    assert tshark_only.json()["items"][0]["challenge_title"] == "Filter Challenge Two"
    assert tshark_only.json()["items"][0]["file_name"] == "two.pcap"

    # Filter by challenge_id + status combined
    ch2_queued = mem_cli.get(f"/api/v1/jobs?challenge_id={ch_2}&status=queued")
    assert ch2_queued.status_code == 200
    assert [x["id"] for x in ch2_queued.json()["items"]] == [str(tied_uuids[3])]

    # Invalid status / tool_id / pagination bounds rejected cleanly
    assert mem_cli.get("/api/v1/jobs?status=pwned").status_code == 400
    assert mem_cli.get("/api/v1/jobs?tool_id=bash").status_code == 400
    assert mem_cli.get("/api/v1/jobs?limit=0").status_code == 422
    assert mem_cli.get("/api/v1/jobs?limit=201").status_code == 422
    assert mem_cli.get("/api/v1/jobs?offset=-1").status_code == 422


def test_p1_4a_global_history_job_details_and_artifact_download_provenance(
    admin_client: tuple[TestClient, str],
    member_client: tuple[TestClient, str],
) -> None:
    """Verify completed job details in global history include redacted output and working JobArtifact download links."""
    adm_cli, adm_csrf = admin_client
    mem_cli, mem_csrf = member_client
    mem_hdr = {"X-CSRF-Token": mem_csrf}
    adm_hdr = {"X-CSRF-Token": adm_csrf}

    ch_id = _create_challenge(
        mem_cli,
        mem_csrf,
        "Artifact Provenance Case",
        flag_regex=r"FLAG4A\{[A-Za-z0-9_]+\}",
    )
    fid = _upload_sample(
        mem_cli,
        mem_csrf,
        ch_id,
        filename="captured_notes.bin",
        content=b"Safe line one\nSecret token FLAG4A{do_not_expose_raw} end\n",
    )

    job_resp = mem_cli.post(
        f"/api/v1/challenges/{ch_id}/jobs",
        json={
            "tool_id": "strings",
            "file_id": fid,
            "params": {"min_len": 5, "encoding": "s", "offset_radix": "d"},
        },
        headers=mem_hdr,
    )
    assert job_resp.status_code == 201, job_resp.text
    job_id = str(job_resp.json()["id"])

    global_list = mem_cli.get(f"/api/v1/jobs?challenge_id={ch_id}")
    assert global_list.status_code == 200
    items = global_list.json()["items"]
    assert len(items) == 1
    entry = items[0]
    assert entry["id"] == job_id
    assert entry["status"] == "succeeded"
    assert entry["challenge_title"] == "Artifact Provenance Case"
    assert entry["file_name"] == "captured_notes.bin"
    assert entry["params_json"] == {"min_len": 5, "encoding": "s", "offset_radix": "d"}
    assert entry["started_at"] is not None and entry["finished_at"] is not None
    assert len(entry["artifacts"]) >= 1

    stdout_art = next(a for a in entry["artifacts"] if a["artifact_type"] == "stdout")
    dl = mem_cli.get(f"/api/v1/jobs/{job_id}/artifacts/{stdout_art['id']}/download")
    assert dl.status_code == 200
    assert dl.headers.get("x-content-type-options") == "nosniff"
    assert dl.headers.get("cache-control") == "no-store"
    assert dl.headers.get("content-disposition", "").startswith('attachment; filename="')
    text = dl.content.decode("utf-8")
    assert "FLAG4A{do_not_expose_raw}" not in text
    assert "***REDACTED***" in text

    # Cross-user non-owner member cannot download admin's job artifact
    adm_ch = _create_challenge(adm_cli, adm_csrf, "Admin Only Job Artifact")
    adm_fid = _upload_sample(adm_cli, adm_csrf, adm_ch, filename="adm.bin")
    adm_job = adm_cli.post(
        f"/api/v1/challenges/{adm_ch}/jobs",
        json={"tool_id": "strings", "file_id": adm_fid, "params": {}},
        headers=adm_hdr,
    ).json()
    adm_art_id = adm_job["artifacts"][0]["id"]
    assert (
        mem_cli.get(f"/api/v1/jobs/{adm_job['id']}/artifacts/{adm_art_id}/download").status_code
        == 403
    )


def test_p1_4b_all_five_tools_default_and_nondefault_allowlisted_params(
    member_client: tuple[TestClient, str],
) -> None:
    """Verify every allowlisted tool executes cleanly with both default and non-default typed parameters."""
    mem_cli, mem_csrf = member_client
    mem_hdr = {"X-CSRF-Token": mem_csrf}

    ch_id = _create_challenge(mem_cli, mem_csrf, "P1-4B Complete Tool Parameter Matrix")

    png_buf = io.BytesIO()
    Image.new("RGB", (2, 2), color=(12, 34, 56)).save(png_buf, format="PNG")
    png_fid = _upload_sample(
        mem_cli,
        mem_csrf,
        ch_id,
        filename="sample.png",
        content=png_buf.getvalue(),
    )

    pcap_header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    pcap_fid = _upload_sample(
        mem_cli,
        mem_csrf,
        ch_id,
        filename="capture.pcap",
        content=pcap_header,
    )

    matrix: list[tuple[str, str, dict[str, Any], dict[str, Any], list[str]]] = [
        # 1. file: defaults + brief/mime enabled
        ("file", png_fid, {}, {"brief": False, "mime": False}, ["./target_artifact"]),
        (
            "file",
            png_fid,
            {"brief": True, "mime": True},
            {"brief": True, "mime": True},
            ["-b", "--mime", "./target_artifact"],
        ),
        # 2. strings: defaults + custom min_len/encoding/offset_radix (including 'none')
        (
            "strings",
            png_fid,
            {},
            {"min_len": 4, "encoding": "s", "offset_radix": "x"},
            ["-n 4", "-e s", "-t x"],
        ),
        (
            "strings",
            png_fid,
            {"min_len": 6, "encoding": "S", "offset_radix": "none"},
            {"min_len": 6, "encoding": "S", "offset_radix": "none"},
            ["-n 6", "-e S"],
        ),
        # 3. exiftool: defaults + json_output/numeric enabled
        (
            "exiftool",
            png_fid,
            {},
            {"json_output": False, "numeric": False},
            ["-G -a -s"],
        ),
        (
            "exiftool",
            png_fid,
            {"json_output": True, "numeric": True},
            {"json_output": True, "numeric": True},
            ["-j", "-n"],
        ),
        # 4. binwalk: defaults + search_all/verbose enabled (never -e)
        (
            "binwalk",
            png_fid,
            {},
            {"search_all": False, "verbose": False},
            ["./target_artifact"],
        ),
        (
            "binwalk",
            png_fid,
            {"search_all": True, "verbose": True},
            {"search_all": True, "verbose": True},
            ["-v", "./target_artifact"],
        ),
        # 5. tshark: defaults (max_packets=500) + dns mode with max_packets=5000
        (
            "tshark",
            pcap_fid,
            {},
            {"mode": "summary", "max_packets": 500},
            ["-n", "-c 500"],
        ),
        (
            "tshark",
            pcap_fid,
            {"mode": "dns", "max_packets": 5000},
            {"mode": "dns", "max_packets": 5000},
            ["-n", "-c 5000", "-Y dns"],
        ),
    ]

    for tool_id, target_fid, req_params, expected_norm, expected_cli_tokens in matrix:
        resp = mem_cli.post(
            f"/api/v1/challenges/{ch_id}/jobs",
            json={"tool_id": tool_id, "file_id": target_fid, "params": req_params},
            headers=mem_hdr,
        )
        assert resp.status_code == 201, f"{tool_id} ({req_params}) failed: {resp.text}"
        body = resp.json()
        assert body["status"] == "succeeded", f"{tool_id} status={body['status']}: {body}"
        assert body["params_json"] == expected_norm
        for tok in expected_cli_tokens:
            assert tok in body["equivalent_cli"]
        if tool_id == "binwalk":
            assert " -e" not in body["equivalent_cli"]
            if req_params.get("search_all"):
                expected_all_flag = "-a" if "binwalk3" in body["equivalent_cli"] else "-I"
                assert expected_all_flag in body["equivalent_cli"]


def test_p1_4b_invalid_params_extra_keys_and_command_injection_rejected(
    app: Any,
    member_client: tuple[TestClient, str],
) -> None:
    """Verify out-of-range, wrong-type, extra/undocumented, and command/argument injection inputs are rejected server-side."""
    mem_cli, mem_csrf = member_client
    mem_hdr = {"X-CSRF-Token": mem_csrf}

    ch_id = _create_challenge(mem_cli, mem_csrf, "P1-4B Parameter Rejection & Injection Guard")
    fid = _upload_sample(mem_cli, mem_csrf, ch_id, filename="guard_sample.bin")

    disallowed_tools = [
        "bash",
        "sh",
        "/bin/sh",
        "python3",
        "nc",
        "curl",
        "file; id",
        "strings && whoami",
        "../bin/sh",
    ]
    for bad_tool in disallowed_tools:
        r = mem_cli.post(
            f"/api/v1/challenges/{ch_id}/jobs",
            json={"tool_id": bad_tool, "file_id": fid, "params": {}},
            headers=mem_hdr,
        )
        assert r.status_code == 400, f"Expected 400 for disallowed tool_id={bad_tool!r}, got {r.status_code}"

    malicious_or_invalid_cases: list[tuple[str, dict[str, Any]]] = [
        # Out-of-bounds numeric ranges
        ("strings", {"min_len": 2}),
        ("strings", {"min_len": 65}),
        ("strings", {"min_len": "4; id"}),
        ("tshark", {"max_packets": 0}),
        ("tshark", {"max_packets": 5001}),
        ("tshark", {"max_packets": "500 && id"}),
        # Disallowed enum / flag-injection strings
        ("strings", {"encoding": "utf8"}),
        ("strings", {"encoding": "s; whoami"}),
        ("strings", {"offset_radix": "hex"}),
        ("strings", {"offset_radix": "x --help"}),
        ("tshark", {"mode": "live"}),
        ("tshark", {"mode": "summary -w /tmp/pwn.pcap"}),
        # Invalid boolean payloads
        ("file", {"brief": "not_a_boolean"}),
        ("exiftool", {"json_output": ["bad"]}),
        ("binwalk", {"search_all": {"nested": True}}),
        # Extra / undocumented executor internals forbidden by StrictToolParams(extra="forbid")
        ("file", {"raw_args": "--files-from=/etc/passwd"}),
        ("strings", {"min_len": 4, "extra_flag": "-a"}),
        ("exiftool", {"config": "/tmp/evil.cfg"}),
        ("binwalk", {"extract": True}),
        ("binwalk", {"e": True}),
        ("tshark", {"shell": True}),
        ("tshark", {"binary_path": "/bin/sh"}),
        ("tshark", {"cwd": "/etc"}),
        ("tshark", {"env": {"LD_PRELOAD": "/tmp/evil.so"}}),
        ("file", {"target_relpath": "/etc/shadow"}),
    ]

    for tid, bad_params in malicious_or_invalid_cases:
        resp = mem_cli.post(
            f"/api/v1/challenges/{ch_id}/jobs",
            json={"tool_id": tid, "file_id": fid, "params": bad_params},
            headers=mem_hdr,
        )
        assert resp.status_code == 400, (
            f"Expected 400 for {tid} with {bad_params!r}, got {resp.status_code}: {resp.text}"
        )
        # Ensure error response never leaks internal storage/workdir paths
        assert str(app.state.settings.storage_dir) not in resp.text
        assert str(app.state.settings.workdir_dir) not in resp.text

    # Confirm zero jobs were persisted for any rejected request
    with app.state.session_factory() as db:
        persisted_count = db.query(Job).filter(Job.challenge_id == uuid.UUID(ch_id)).count()
        assert persisted_count == 0


def test_p1_4_frontend_backend_tool_param_parity_and_security_source_invariants() -> None:
    """Verify exact 1:1 tool/parameter parity between backend TOOL_REGISTRY and frontend toolParamsState.ts, plus executor invariants."""
    repo_root = Path(__file__).resolve().parents[3]
    ts_state = (repo_root / "frontend/src/features/jobs/toolParamsState.ts").read_text(
        encoding="utf-8"
    )
    ts_form = (repo_root / "frontend/src/features/jobs/ToolParametersForm.tsx").read_text(
        encoding="utf-8"
    )
    ts_history = (repo_root / "frontend/src/features/jobs/JobsAndToolsViews.tsx").read_text(
        encoding="utf-8"
    )
    ts_ws = (repo_root / "frontend/src/features/challenges/ChallengeWorkspaceView.tsx").read_text(
        encoding="utf-8"
    )
    ts_forensics = (repo_root / "frontend/src/features/labs/ForensicsLabView.tsx").read_text(
        encoding="utf-8"
    )
    py_executor = (repo_root / "backend/runner/executor.py").read_text(encoding="utf-8")

    # Executor security boundary unchanged
    assert "shell=False" in py_executor
    assert "shell=True" not in py_executor

    # Every backend tool and parameter appears in frontend ALLOWLISTED_TOOL_PARAM_CATALOG
    backend_tools = set(TOOL_REGISTRY.keys())
    assert backend_tools == {
        "file",
        "strings",
        "exiftool",
        "binwalk",
        "tshark",
        "readelf",
        "objdump",
        "pdfid",
        "sevenz",
        "steghide_info",
        "upx_info",
    }

    catalog_block_match = re.search(
        r"ALLOWLISTED_TOOL_PARAM_CATALOG[\s\S]*?=\s*\{([\s\S]*?)\n\};",
        ts_state,
    )
    assert catalog_block_match is not None
    catalog_src = catalog_block_match.group(1)
    frontend_param_names = set(re.findall(r'name:\s*"([a-z_]+)"', catalog_src))

    backend_param_names = {
        field_name
        for spec in TOOL_REGISTRY.values()
        for field_name in spec.param_model.model_fields.keys()
    }
    assert frontend_param_names == backend_param_names

    # Views integrate ToolParametersForm, JobPollingCoordinator, OutputDock, and challenge navigation
    assert "ToolParametersForm" in ts_ws
    assert "ToolParametersForm" in ts_forensics
    assert "validateAndBuildToolParams" in ts_ws
    assert "validateAndBuildToolParams" in ts_forensics
    assert "JobPollingCoordinator" in ts_history
    assert "OutputDock" in ts_history
    assert "downloadJobArtifact" in ts_history
    assert "onOpenChallenge" in ts_history
    assert 'aria-label="Strings character encoding"' in ts_form
    assert 'aria-label="Strings offset radix"' in ts_form

