"""Regression test suite covering security hardening findings F-01 through F-15."""

from __future__ import annotations

import io
import logging
import multiprocessing
import secrets
import stat
import uuid
import zipfile
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from PIL import Image
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

import app.main as app_main
from app.core.logging import JsonFormatter
from app.core.security import LoginRateLimiter
from app.db.base import utc_now
from app.db.models import AnalysisResult, ChallengeFile, Flag, JobArtifact, SessionRecord, User, Writeup
from engines.file_analyzer.analyzer import inspect_archive_safety
from engines.flags import compile_safe_flag_regex, validate_safe_flag_regex
from runner.executor import execute_argv
from runner.limits import ResourceLimits


def _mp_run_when_ready(ready: object, target: object, args: tuple[object, ...]) -> None:
    # Load what the workers use first, so each time limit below covers only the code under test.
    import engines.file_analyzer.analyzer
    import engines.flags
    import engines.forensics  # noqa: F401

    ready.set()  # type: ignore[attr-defined]
    target(*args)  # type: ignore[operator]


def _start_isolated(ctx: object, target: object, args: tuple[object, ...]) -> multiprocessing.Process:
    """Start a worker process and return once it is about to run `target`."""
    ready = ctx.Event()  # type: ignore[attr-defined]
    proc = ctx.Process(target=_mp_run_when_ready, args=(ready, target, args))  # type: ignore[attr-defined]
    proc.start()
    if not ready.wait(timeout=60.0):
        proc.terminate()
        proc.join(timeout=1.0)
        pytest.fail("Isolated worker did not start within 60s")
    return proc


def _mp_run_regex_worker(pattern: str, text: str, err_q: object) -> None:
    try:
        compiled = validate_safe_flag_regex(pattern)
        list(compiled.finditer(text))
    except BaseException as exc:  # pragma: no cover - surfaced via queue
        err_q.put(repr(exc))  # type: ignore[attr-defined]


def _run_regex_isolated(pattern: str, text: str, *, timeout_seconds: float = 2.0) -> None:
    ctx = multiprocessing.get_context("forkserver")
    err_q = ctx.Queue()
    proc = _start_isolated(ctx, _mp_run_regex_worker, (pattern, text, err_q))
    proc.join(timeout=timeout_seconds)
    if proc.is_alive():
        proc.terminate()
        proc.join(timeout=1.0)
        pytest.fail(f"Regex timed out after {timeout_seconds}s in isolated process: {pattern}")
    assert proc.exitcode == 0, f"Isolated regex worker exited with {proc.exitcode}"
    if not err_q.empty():
        pytest.fail(f"Isolated regex worker raised: {err_q.get_nowait()}")


def _login_raw(client: TestClient, username: str, password: str) -> tuple[str, str]:
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    cookie = resp.cookies.get("ctfforge_session")
    assert cookie
    return cookie, str(resp.json()["csrf_token"])


def test_f01_logout_persists_revocation_and_blocks_cookie_replay(app) -> None:
    with TestClient(app) as cli:
        raw_cookie, csrf = _login_raw(cli, "admin", "AdminPass123!")
        logout_resp = cli.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf})
        assert logout_resp.status_code == 200

    with app.state.session_factory() as db:
        sess = db.scalar(select(SessionRecord))
        assert sess is not None
        assert sess.revoked_at is not None

    # Replay captured cookie + CSRF token on a fresh client
    with TestClient(app) as replay_cli:
        replay_cli.cookies.set("ctfforge_session", raw_cookie)
        assert replay_cli.get("/api/v1/auth/me").status_code == 401
        assert (
            replay_cli.post(
                "/api/v1/challenges",
                json={"title": "ReplayAttack", "category": "misc"},
                headers={"X-CSRF-Token": csrf},
            ).status_code
            == 401
        )


def test_expired_session_deactivated_user_and_disallowed_referer_rejected(app) -> None:
    with TestClient(app) as cli:
        _cookie, csrf = _login_raw(cli, "member", "MemberPass123!")

        # Disallowed Referer when Origin is absent
        bad_ref = cli.post(
            "/api/v1/challenges",
            json={"title": "RefererCSRF", "category": "misc"},
            headers={"X-CSRF-Token": csrf, "Referer": "https://evil.example.com/pwn"},
        )
        assert bad_ref.status_code == 403
        assert "Referer" in bad_ref.json()["error"]["message"]

        # Expired session rejected on both GET and POST
        with app.state.session_factory() as db:
            sess = db.scalar(select(SessionRecord))
            assert sess is not None
            sess.expires_at = utc_now() - timedelta(minutes=5)
            db.commit()

        assert cli.get("/api/v1/auth/me").status_code == 401
        assert (
            cli.post(
                "/api/v1/challenges",
                json={"title": "ExpiredSess", "category": "misc"},
                headers={"X-CSRF-Token": csrf},
            ).status_code
            == 401
        )

    # Deactivated user mid-session rejected on both GET and POST
    with TestClient(app) as cli2:
        _cookie2, csrf2 = _login_raw(cli2, "member", "MemberPass123!")
        with app.state.session_factory() as db:
            usr = db.scalar(select(User).where(User.username == "member"))
            assert usr is not None
            usr.is_active = False
            db.commit()

        assert cli2.get("/api/v1/auth/me").status_code == 401
        assert (
            cli2.post(
                "/api/v1/challenges",
                json={"title": "InactiveUser", "category": "misc"},
                headers={"X-CSRF-Token": csrf2},
            ).status_code
            == 401
        )


def test_f02_and_f11_plaintext_flags_redacted_across_analysis_jobs_artifacts_and_logs(
    app,
    member_client: tuple[TestClient, str],
) -> None:
    cli, csrf = member_client
    ch_id = cli.post(
        "/api/v1/challenges",
        json={"title": "VaultOnlyChallenge", "category": "misc"},
        headers={"X-CSRF-Token": csrf},
    ).json()["id"]

    secret_inner = "vault_only_secret_flag_991"
    full_flag = f"CTF{{{secret_inner}}}"
    payload_bytes = f"header_string\nComment {full_flag}\ntrailer_string\n".encode("utf-8")

    up = cli.post(
        f"/api/v1/challenges/{ch_id}/files",
        files={"file": ("clue.txt", payload_bytes, "text/plain")},
        headers={"X-CSRF-Token": csrf},
    )
    assert up.status_code == 201
    file_id = up.json()["id"]

    # Check analysis API and DB analysis_results.payload_json never contain plaintext secret
    ana = cli.get(f"/api/v1/challenges/{ch_id}/files/{file_id}/analysis")
    assert ana.status_code == 200
    assert secret_inner not in ana.text
    assert "CTF{***REDACTED***}" in ana.text

    with app.state.session_factory() as db:
        rows = db.scalars(select(AnalysisResult)).all()
        assert len(rows) > 0
        for row in rows:
            assert secret_inner not in str(row.payload_json)

    # Run strings tool job and verify job stdout_preview, SSE stream, and stored artifact blob are redacted
    job_resp = cli.post(
        f"/api/v1/challenges/{ch_id}/jobs",
        json={"tool_id": "strings", "file_id": file_id, "params": {"min_len": 4}},
        headers={"X-CSRF-Token": csrf},
    )
    assert job_resp.status_code == 201
    job_obj = job_resp.json()
    assert secret_inner not in job_obj["stdout_preview"]
    assert "CTF{***REDACTED***}" in job_obj["stdout_preview"]

    sse = cli.get(f"/api/v1/jobs/{job_obj['id']}/stream")
    assert sse.status_code == 200
    assert secret_inner not in sse.text
    assert "CTF{***REDACTED***}" in sse.text

    with app.state.session_factory() as db:
        arts = db.scalars(
            select(JobArtifact).where(JobArtifact.job_id == uuid.UUID(job_obj["id"]))
        ).all()
        assert len(arts) >= 1
        for art in arts:
            art_path = app.state.settings.storage_dir / art.storage_relpath
            assert secret_inner not in art_path.read_text(encoding="utf-8", errors="replace")

    # Audited reveal still recovers exact plaintext from encrypted vault
    flags = cli.get(f"/api/v1/challenges/{ch_id}/flags").json()["items"]
    assert len(flags) == 1
    assert secret_inner not in str(flags)
    rev = cli.get(f"/api/v1/challenges/{ch_id}/flags/{flags[0]['id']}/reveal")
    assert rev.status_code == 200
    assert rev.json()["value"] == full_flag

    # F-11: Free-form log string and formatted exception traceback scrub inline flags
    fmt = JsonFormatter()
    try:
        raise RuntimeError("failure with FLAG{trace_secret_flag_88}")
    except RuntimeError:
        import sys

        rec = logging.LogRecord(
            "ctfforge",
            logging.ERROR,
            __file__,
            1,
            "inline leak CTF{log_secret_flag_77}",
            (),
            sys.exc_info(),
        )
    formatted = fmt.format(rec)
    assert "log_secret_flag_77" not in formatted
    assert "trace_secret_flag_88" not in formatted


def test_f03_multi_user_challenge_and_nested_resource_authorization(
    app,
    admin_client: tuple[TestClient, str],
    member_client: tuple[TestClient, str],
) -> None:
    admin_cli, _admin_csrf = admin_client
    mem_a_cli, mem_a_csrf = member_client

    # Provision a second member user via admin
    u_resp = admin_cli.post(
        "/api/v1/users",
        json={"username": "member_b", "password": "MemberBPass123!", "role": "member"},
        headers={"X-CSRF-Token": _admin_csrf},
    )
    assert u_resp.status_code == 201

    # Member A creates full challenge dataset
    ch_id = mem_a_cli.post(
        "/api/v1/challenges",
        json={"title": "MemberA Private", "category": "crypto"},
        headers={"X-CSRF-Token": mem_a_csrf},
    ).json()["id"]
    hint_id = mem_a_cli.post(
        f"/api/v1/challenges/{ch_id}/hints",
        json={"title": "HintA", "content": "Secret hint"},
        headers={"X-CSRF-Token": mem_a_csrf},
    ).json()["id"]
    file_id = mem_a_cli.post(
        f"/api/v1/challenges/{ch_id}/files",
        files={"file": ("a.txt", b"hello_member_a_payload", "text/plain")},
        headers={"X-CSRF-Token": mem_a_csrf},
    ).json()["id"]
    job_id = mem_a_cli.post(
        f"/api/v1/challenges/{ch_id}/jobs",
        json={"tool_id": "file", "file_id": file_id, "params": {}},
        headers={"X-CSRF-Token": mem_a_csrf},
    ).json()["id"]
    flag_id = mem_a_cli.post(
        f"/api/v1/challenges/{ch_id}/flags",
        json={"value": "CTF{member_a_private_flag}", "status": "confirmed", "mark_challenge_solved": True},
        headers={"X-CSRF-Token": mem_a_csrf},
    ).json()["id"]
    fd_id = mem_a_cli.post(
        f"/api/v1/challenges/{ch_id}/findings",
        json={"title": "FindingA", "category": "crypto", "severity": "high", "confidence": "confirmed", "content": "Private"},
        headers={"X-CSRF-Token": mem_a_csrf},
    ).json()["id"]
    note_id = mem_a_cli.post(
        f"/api/v1/challenges/{ch_id}/notes",
        json={"title": "NoteA", "content_markdown": "Private note"},
        headers={"X-CSRF-Token": mem_a_csrf},
    ).json()["id"]

    # Member B logs in on isolated client
    with TestClient(app) as mem_b_cli:
        _b_cookie, mem_b_csrf = _login_raw(mem_b_cli, "member_b", "MemberBPass123!")

        assert mem_b_cli.get("/api/v1/challenges").json()["meta"]["total"] == 0
        assert mem_b_cli.get("/api/v1/jobs").json()["meta"]["total"] == 0
        assert mem_b_cli.get("/api/v1/dashboard/summary").json()["counts"]["total_challenges"] == 0

        solved_exp = mem_b_cli.get("/api/v1/reports/export-solved?include_flag=true")
        assert solved_exp.status_code == 200
        assert "member_a_private_flag" not in solved_exp.json()["markdown"]

        b_hdrs = {"X-CSRF-Token": mem_b_csrf}
        forbidden_calls = [
            mem_b_cli.get(f"/api/v1/challenges/{ch_id}"),
            mem_b_cli.patch(f"/api/v1/challenges/{ch_id}", json={"title": "Hijacked"}, headers=b_hdrs),
            mem_b_cli.post(f"/api/v1/challenges/{ch_id}/archive", headers=b_hdrs),
            mem_b_cli.get(f"/api/v1/challenges/{ch_id}/hints"),
            mem_b_cli.post(f"/api/v1/challenges/{ch_id}/hints", json={"title": "X", "content": "Y"}, headers=b_hdrs),
            mem_b_cli.patch(f"/api/v1/challenges/{ch_id}/hints/{hint_id}", json={"is_unlocked": False}, headers=b_hdrs),
            mem_b_cli.get(f"/api/v1/challenges/{ch_id}/files"),
            mem_b_cli.post(f"/api/v1/challenges/{ch_id}/files", files={"file": ("x.txt", b"x", "text/plain")}, headers=b_hdrs),
            mem_b_cli.get(f"/api/v1/challenges/{ch_id}/files/{file_id}/hex"),
            mem_b_cli.get(f"/api/v1/challenges/{ch_id}/files/{file_id}/analysis"),
            mem_b_cli.post(f"/api/v1/challenges/{ch_id}/files/{file_id}/analyze", headers=b_hdrs),
            mem_b_cli.get(f"/api/v1/challenges/{ch_id}/flags"),
            mem_b_cli.post(f"/api/v1/challenges/{ch_id}/flags", json={"value": "CTF{x}"}, headers=b_hdrs),
            mem_b_cli.patch(f"/api/v1/challenges/{ch_id}/flags/{flag_id}", json={"status": "rejected"}, headers=b_hdrs),
            mem_b_cli.get(f"/api/v1/challenges/{ch_id}/flags/{flag_id}/reveal"),
            mem_b_cli.get(f"/api/v1/challenges/{ch_id}/timeline"),
            mem_b_cli.get(f"/api/v1/challenges/{ch_id}/jobs"),
            mem_b_cli.post(f"/api/v1/challenges/{ch_id}/jobs", json={"tool_id": "file", "file_id": file_id, "params": {}}, headers=b_hdrs),
            mem_b_cli.get(f"/api/v1/jobs/{job_id}"),
            mem_b_cli.get(f"/api/v1/jobs/{job_id}/stream"),
            mem_b_cli.post(f"/api/v1/jobs/{job_id}/cancel", headers=b_hdrs),
            mem_b_cli.post(f"/api/v1/jobs/{job_id}/rerun", headers=b_hdrs),
            mem_b_cli.get(f"/api/v1/challenges/{ch_id}/findings"),
            mem_b_cli.post(f"/api/v1/challenges/{ch_id}/findings", json={"title": "X"}, headers=b_hdrs),
            mem_b_cli.patch(f"/api/v1/challenges/{ch_id}/findings/{fd_id}", json={"title": "Y"}, headers=b_hdrs),
            mem_b_cli.delete(f"/api/v1/challenges/{ch_id}/findings/{fd_id}", headers=b_hdrs),
            mem_b_cli.get(f"/api/v1/challenges/{ch_id}/notes"),
            mem_b_cli.post(f"/api/v1/challenges/{ch_id}/notes", json={"title": "X"}, headers=b_hdrs),
            mem_b_cli.patch(f"/api/v1/challenges/{ch_id}/notes/{note_id}", json={"title": "Y"}, headers=b_hdrs),
            mem_b_cli.delete(f"/api/v1/challenges/{ch_id}/notes/{note_id}", headers=b_hdrs),
            mem_b_cli.get(f"/api/v1/challenges/{ch_id}/writeup"),
            mem_b_cli.put(f"/api/v1/challenges/{ch_id}/writeup", json={"title": "W"}, headers=b_hdrs),
            mem_b_cli.post(f"/api/v1/challenges/{ch_id}/report/export", json={"include_flag": True}, headers=b_hdrs),
        ]
        for resp in forbidden_calls:
            assert resp.status_code == 403, f"Expected 403, got {resp.status_code}: {resp.text}"

    # Admin retains legitimate administrative visibility across member challenges
    assert admin_cli.get(f"/api/v1/challenges/{ch_id}").status_code == 200


def test_f04_redos_validation_rejects_nested_and_overlapping_patterns(
    member_client: tuple[TestClient, str],
) -> None:
    cli, csrf = member_client

    evil_patterns = (
        r"((a+)+)b",
        r"(a+)+b",
        r"(a|a)+b",
        r"(a|ab)+",
        r"([a-z]+)*c",
        r"((?:foo|bar+)+)",
        r".*.*",
        r"[a-z]+[a-z0-9]+",
        r"(?=(a+))\1",
        # Hardening 2 adversarial bypass classes
        r"(x+)(x+)(x+)(x+)!",
        r"[b-z]+x[b-z]+x[b-z]+!",
        r"x{1,256}x{1,256}x{1,256}!",
        r"(x|x)(x|x)(x|x)!",
        r"flag\{[^}\r\n]+\}",
        r"CTF\{.+\}",
        r"CTF\{[a-z]*[a-z0-9]*\}",
        r"CTF\{[a-z]?[a-z0-9]?\}",
        r"(?:[a-z]+)+",
        r"([a-z]+)\1",
        # Hardening 3 character-class modeling & barrier bypass classes
        r"CTF\{[a\n]+[b\n]+[c\n]+[d\n]+!\}",
        r"CTF\{[a\r]+[b\r]+!\}",
        r"CTF\{[a\t]+[b\t]+!\}",
        r"CTF\{\s+[\n1]+\s+[\n2]+!\}",
        r"CTF\{\s+[a-z]+\}",
        r"CTF\{[^C\r\n]+[\t]+[^C\r\n]+[\t]+!\}",
        r"flag\{[^{}\r\n]+\}",
        r"CTF\{[\+-0]+[/]+[\+-0]+[/]+!\}",
        r"CTF\{[a-\}]+[0-9]+\}",
        r"CTF\{[a-c-e]+\}",
        r"CTF\{[a-z-]+\}",
        r"CTF\{[a-Z]+\}",
        r"a[a-z]{1,256}!",
        r"CTF\{[a-z]{1,64}[a-z0-9]{1,64}\}",
        r"CTF\{[a-z]+x[a-z]+\}",
        "CTF{[a\t]+}",
        "CTF{[a\n]+}",
    )
    for pat in evil_patterns:
        assert compile_safe_flag_regex(pat) is None, f"Should have rejected: {pat}"
        with pytest.raises(ValueError):
            validate_safe_flag_regex(pat)

    safe_patterns = (
        r"CTF\{[A-Za-z0-9_\-]{4,64}\}",
        r"(?:CTF|FLAG|HTB)\{[a-f0-9]+\}",
        r"MYCTF\{[A-Z]+_[0-9]+\}",
        r"SEKRET_[0-9A-F]{16}",
        r"CTF\{[a-z]+_[a-z]+\}",
    )
    adversarial_blob = ("x" * 120_000) + ("A" * 5_000) + ("CTF{" + "a_" * 60_000)
    for pat in safe_patterns:
        compiled = compile_safe_flag_regex(pat)
        assert compiled is not None, f"Should have allowed: {pat}"
        _run_regex_isolated(pat, adversarial_blob, timeout_seconds=2.0)

    bad_create = cli.post(
        "/api/v1/challenges",
        json={"title": "ReDoS", "category": "misc", "flag_format_regex": r"CTF\{[a\n]+[b\n]+[c\n]+[d\n]+!\}"},
        headers={"X-CSRF-Token": csrf},
    )
    assert bad_create.status_code == 400

    ch_id = cli.post(
        "/api/v1/challenges",
        json={"title": "SafeRegex", "category": "misc", "flag_format_regex": r"CTF\{[a-f0-9]+\}"},
        headers={"X-CSRF-Token": csrf},
    ).json()["id"]
    bad_patch = cli.patch(
        f"/api/v1/challenges/{ch_id}",
        json={"flag_format_regex": r"CTF\{[\+-0]+[/]+[\+-0]+[/]+!\}"},
        headers={"X-CSRF-Token": csrf},
    )
    assert bad_patch.status_code == 400


def test_f05_and_f10_pillow_limit_and_archive_safety_small_entries_and_over_500() -> None:
    assert Image.MAX_IMAGE_PIXELS == 16_000_000

    # Aggregate zip bomb across entries < 1 MB each
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for i in range(4):
            zf.writestr(f"zero_{i}.bin", b"\x00" * (120 * 1024))
    rep = inspect_archive_safety(buf.getvalue(), "zip")
    assert rep is not None
    assert rep["zip_bomb_indicator"] is True

    # Archive with > 500 entries emits explicit warning & tracks total_entry_count
    buf_many = io.BytesIO()
    with zipfile.ZipFile(buf_many, "w", compression=zipfile.ZIP_STORED) as zf:
        for i in range(510):
            zf.writestr(f"e_{i}.txt", b"x")
    rep_many = inspect_archive_safety(buf_many.getvalue(), "zip")
    assert rep_many is not None
    assert rep_many["total_entry_count"] == 510
    assert rep_many["entry_count"] == 500
    assert rep_many["excessive_entries"] is True
    assert any("510 entries" in w for w in rep_many["warnings"])


def test_f06_rate_limiter_isolation_and_persistent_account_lockout(app) -> None:
    limiter = LoginRateLimiter(max_attempts=5, window_seconds=60)
    for _ in range(4):
        limiter.record_failure("127.0.0.1", "victim")
    limiter.reset_for_user("127.0.0.1", "attacker")
    assert limiter.is_limited("127.0.0.1", "victim") is False
    limiter.record_failure("127.0.0.1", "victim")
    assert limiter.is_limited("127.0.0.1", "victim") is True
    # Attacker sharing 127.0.0.1 is unaffected until shared IP ceiling hits
    assert limiter.is_limited("127.0.0.1", "attacker") is False

    # Integration: 5 failures persist User.locked_until in DB even if in-memory limiter resets
    with TestClient(app) as cli:
        for _ in range(5):
            r = cli.post("/api/v1/auth/login", json={"username": "member", "password": "WrongPassword!"})
            assert r.status_code == 401

        with app.state.session_factory() as db:
            usr = db.scalar(select(User).where(User.username == "member"))
            assert usr is not None
            assert usr.locked_until is not None

        # Simulate process restart with fresh empty in-memory limiter:
        # Persistent DB lockout still blocks login even with the valid password, while returning
        # the same public 401 response as an invalid/nonexistent account (QA-A-05).
        app.state.login_rate_limiter = LoginRateLimiter(max_attempts=5, window_seconds=60)
        locked_resp = cli.post(
            "/api/v1/auth/login",
            json={"username": "member", "password": "MemberPass123!"},
        )
        assert locked_resp.status_code == 401
        assert locked_resp.json()["error"]["code"] == "unauthorized"
        assert locked_resp.json()["error"]["message"] == "Invalid username or password"
        assert locked_resp.cookies.get(app.state.settings.session_cookie_name) is None


def test_f07_executor_home_tmpdir_isolation_and_private_permissions(app, tmp_path: Path) -> None:
    job_dir = tmp_path / "isolated_job"
    job_dir.mkdir(mode=0o700)
    res = execute_argv(
        ["/bin/sh", "-c", 'printf "%s|%s|%s" "$HOME" "$TMPDIR" "$(pwd)"'],
        cwd=job_dir,
        limits=ResourceLimits(wall_timeout_seconds=3, cpu_seconds=3, memory_mb=256, fsize_mb=4),
    )
    assert res.status == "succeeded"
    parts = res.stdout.strip().split("|")
    assert len(parts) == 3
    assert parts[0] == str(job_dir)
    assert parts[1] == str(job_dir)
    assert parts[2] == str(job_dir)

    assert stat.S_IMODE(app.state.settings.storage_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE(app.state.settings.workdir_dir.stat().st_mode) == 0o700


def test_f08_create_finding_rejects_cross_challenge_file_or_job_fk(
    member_client: tuple[TestClient, str],
) -> None:
    cli, csrf = member_client
    ch_a = cli.post(
        "/api/v1/challenges",
        json={"title": "ChalA", "category": "misc"},
        headers={"X-CSRF-Token": csrf},
    ).json()["id"]
    ch_b = cli.post(
        "/api/v1/challenges",
        json={"title": "ChalB", "category": "misc"},
        headers={"X-CSRF-Token": csrf},
    ).json()["id"]

    file_b = cli.post(
        f"/api/v1/challenges/{ch_b}/files",
        files={"file": ("b.txt", b"hello_b", "text/plain")},
        headers={"X-CSRF-Token": csrf},
    ).json()["id"]
    job_b = cli.post(
        f"/api/v1/challenges/{ch_b}/jobs",
        json={"tool_id": "file", "file_id": file_b, "params": {}},
        headers={"X-CSRF-Token": csrf},
    ).json()["id"]

    bad_file = cli.post(
        f"/api/v1/challenges/{ch_a}/findings",
        json={"title": "CrossFile", "file_id": file_b},
        headers={"X-CSRF-Token": csrf},
    )
    assert bad_file.status_code == 400

    bad_job = cli.post(
        f"/api/v1/challenges/{ch_a}/findings",
        json={"title": "CrossJob", "job_id": job_b},
        headers={"X-CSRF-Token": csrf},
    )
    assert bad_job.status_code == 400


def test_f09_concurrent_upload_quota_enforcement(app) -> None:
    app.state.settings.max_file_size_bytes = 2000
    app.state.settings.max_challenge_size_bytes = 1200

    with TestClient(app) as cli:
        raw_cookie, csrf = _login_raw(cli, "member", "MemberPass123!")
        ch_id = cli.post(
            "/api/v1/challenges",
            json={"title": "ConcurrentQuota", "category": "misc"},
            headers={"X-CSRF-Token": csrf},
        ).json()["id"]

    def _upload(idx: int) -> int:
        payload = secrets.token_bytes(800)
        with TestClient(app) as worker_cli:
            worker_cli.cookies.set("ctfforge_session", raw_cookie)
            r = worker_cli.post(
                f"/api/v1/challenges/{ch_id}/files",
                files={"file": (f"part_{idx}.bin", payload, "application/octet-stream")},
                headers={"X-CSRF-Token": csrf},
            )
            return r.status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        statuses = sorted(pool.map(_upload, (1, 2)))

    assert statuses == [201, 413]
    with app.state.session_factory() as db:
        files = db.scalars(
            select(ChallengeFile).where(ChallengeFile.challenge_id == uuid.UUID(ch_id))
        ).all()
        assert len(files) == 1
        assert sum(f.size_bytes for f in files) == 800


def test_f12_db_unique_constraints_and_f13_lazy_main_and_f14_security_headers(
    app,
    member_client: tuple[TestClient, str],
) -> None:
    # F-13: No eager module-level ASGI app created at import time
    assert not hasattr(app_main, "app")

    cli, csrf = member_client
    ch_id = cli.post(
        "/api/v1/challenges",
        json={"title": "Constraints", "category": "misc"},
        headers={"X-CSRF-Token": csrf},
    ).json()["id"]

    # F-14: Security headers present on success and error responses
    ok_resp = cli.get("/api/v1/health")
    assert ok_resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert ok_resp.headers.get("X-Frame-Options") == "DENY"
    assert ok_resp.headers.get("Referrer-Policy") == "strict-origin-when-cross-origin"
    assert "default-src 'self'" in ok_resp.headers.get("Content-Security-Policy", "")

    with TestClient(app) as unauth_cli:
        err_resp = unauth_cli.get("/api/v1/auth/me")
        assert err_resp.status_code == 401
        assert err_resp.headers.get("X-Content-Type-Options") == "nosniff"
        assert err_resp.headers.get("X-Frame-Options") == "DENY"

    # F-12: Composite unique constraints enforced at DB level
    ch_uuid = uuid.UUID(ch_id)
    with app.state.session_factory() as db:
        db.add(
            Flag(
                challenge_id=ch_uuid,
                value_encrypted="enc1",
                value_hmac="a" * 64,
                value_masked="CTF{***REDACTED***}",
                status="candidate",
                source_type="manual",
            )
        )
        db.commit()
        db.add(
            Flag(
                challenge_id=ch_uuid,
                value_encrypted="enc2",
                value_hmac="a" * 64,
                value_masked="CTF{***REDACTED***}",
                status="candidate",
                source_type="manual",
            )
        )
        with pytest.raises(IntegrityError):
            db.commit()
        db.rollback()

        db.add(
            Writeup(
                challenge_id=ch_uuid,
                version=1,
                title="v1",
                content_markdown="c1",
                lessons_learned="",
                include_flag_explicit=False,
                is_published_kb=False,
            )
        )
        db.commit()
        db.add(
            Writeup(
                challenge_id=ch_uuid,
                version=1,
                title="v1-dup",
                content_markdown="c2",
                lessons_learned="",
                include_flag_explicit=False,
                is_published_kb=False,
            )
        )
        with pytest.raises(IntegrityError):
            db.commit()
        db.rollback()


def test_f09_cross_challenge_identical_blob_race_and_rollback(
    app: object,
    member_client: tuple[TestClient, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import fcntl
    import os
    import stat
    from concurrent.futures import ThreadPoolExecutor

    from fastapi import FastAPI
    from sqlalchemy.orm import Session

    from app.db.models import ChallengeFile
    from app.uploads.storage import blob_publish_lock, resolve_blob_path

    assert isinstance(app, FastAPI)
    cli, csrf = member_client
    settings = app.state.settings
    monkeypatch.setattr(settings, "max_challenge_size_bytes", 10_000)

    def _new_chal(title: str) -> str:
        resp = cli.post(
            "/api/v1/challenges",
            json={"title": title, "category": "misc"},
            headers={"X-CSRF-Token": csrf},
        )
        assert resp.status_code == 201
        return str(resp.json()["id"])

    ch_a = _new_chal("RaceQuotaFull")
    ch_b = _new_chal("RaceUnderQuota")
    ch_c = _new_chal("DedupOne")
    ch_d = _new_chal("DedupTwo")
    ch_e = _new_chal("RollbackCheck")

    # Fill Challenge A near its 10_000-byte quota so a 4_096-byte upload exceeds quota.
    fill_resp = cli.post(
        f"/api/v1/challenges/{ch_a}/files",
        files={"file": ("filler.bin", b"Z" * 8_000, "application/octet-stream")},
        headers={"X-CSRF-Token": csrf},
    )
    assert fill_resp.status_code == 201

    shared_race_payload = b"RACE_IDENTICAL_BYTES_" + os.urandom(4_096 - 21)
    assert len(shared_race_payload) == 4_096
    cookies_copy = dict(cli.cookies)

    def _upload(
        challenge_id: str,
        filename: str,
        payload: bytes = shared_race_payload,
    ) -> tuple[int, dict[str, object]]:
        with TestClient(app, base_url="http://testserver", cookies=cookies_copy) as c:
            r = c.post(
                f"/api/v1/challenges/{challenge_id}/files",
                files={"file": (filename, payload, "application/octet-stream")},
                headers={"X-CSRF-Token": csrf},
            )
            return r.status_code, r.json()

    with ThreadPoolExecutor(max_workers=2) as pool:
        fut_a = pool.submit(_upload, ch_a, "same_a.bin")
        fut_b = pool.submit(_upload, ch_b, "same_b.bin")
        status_a, _ = fut_a.result()
        status_b, body_b = fut_b.result()

    assert status_a == 413
    assert status_b == 201
    import uuid

    file_b_id = uuid.UUID(str(body_b["id"]))
    with app.state.session_factory() as db:
        cf_b = db.get(ChallengeFile, file_b_id)
        assert cf_b is not None
        rel_b = cf_b.storage_relpath
    assert resolve_blob_path(settings.storage_dir, rel_b).is_file()
    hex_resp = cli.get(f"/api/v1/challenges/{ch_b}/files/{file_b_id}/hex")
    assert hex_resp.status_code == 200
    tmp_dir = settings.storage_dir / ".tmp"
    assert list(tmp_dir.glob("*.part")) == []

    # (b) Concurrent identical uploads both under quota deduplicate cleanly.
    dedup_payload = b"DEDUP_BYTES_" + os.urandom(2_048)
    with ThreadPoolExecutor(max_workers=2) as pool:
        fut_c = pool.submit(_upload, ch_c, "dedup_c.bin", dedup_payload)
        fut_d = pool.submit(_upload, ch_d, "dedup_d.bin", dedup_payload)
        status_c, body_c = fut_c.result()
        status_d, body_d = fut_d.result()
    assert status_c == 201
    assert status_d == 201
    with app.state.session_factory() as db:
        cf_c = db.get(ChallengeFile, uuid.UUID(str(body_c["id"])))
        cf_d = db.get(ChallengeFile, uuid.UUID(str(body_d["id"])))
        assert cf_c is not None and cf_d is not None
        rel_dedup = cf_c.storage_relpath
        assert rel_dedup == cf_d.storage_relpath
    assert resolve_blob_path(settings.storage_dir, rel_dedup).is_file()

    # (c) Simulated DB commit failure cleans up newly published blobs while preserving existing shared blobs.
    from app.uploads.storage import StagedUpload, StoredBlob, publish_staged_blob_locked

    orig_commit = Session.commit
    fail_armed = False

    def _arming_publish(staged: StagedUpload, storage_dir: object) -> tuple[StoredBlob, bool]:
        nonlocal fail_armed
        from pathlib import Path

        assert isinstance(storage_dir, Path)
        res = publish_staged_blob_locked(staged, storage_dir)
        fail_armed = True
        return res

    def _failing_commit(self: Session) -> None:
        nonlocal fail_armed
        if fail_armed:
            fail_armed = False
            raise RuntimeError("simulated db commit failure")
        orig_commit(self)

    monkeypatch.setattr("app.api.v1.challenges.publish_staged_blob_locked", _arming_publish)
    monkeypatch.setattr(Session, "commit", _failing_commit)

    import hashlib

    brand_new_bytes = b"ROLLBACK_NEW_BLOB_" + os.urandom(512)
    brand_new_sha = hashlib.sha256(brand_new_bytes).hexdigest()
    brand_new_rel = f"{brand_new_sha[:2]}/{brand_new_sha[2:4]}/{brand_new_sha}.bin"
    with pytest.raises(RuntimeError, match="simulated db commit failure"):
        cli.post(
            f"/api/v1/challenges/{ch_e}/files",
            files={"file": ("brand_new.bin", brand_new_bytes, "application/octet-stream")},
            headers={"X-CSRF-Token": csrf},
        )
    assert not (settings.storage_dir / brand_new_rel).exists()
    assert list(tmp_dir.glob("*.part")) == []

    # Already-referenced shared blob must survive a failed DB commit on Challenge E.
    with pytest.raises(RuntimeError, match="simulated db commit failure"):
        cli.post(
            f"/api/v1/challenges/{ch_e}/files",
            files={"file": ("existing.bin", dedup_payload, "application/octet-stream")},
            headers={"X-CSRF-Token": csrf},
        )
    assert resolve_blob_path(settings.storage_dir, rel_dedup).is_file()
    assert list(tmp_dir.glob("*.part")) == []
    monkeypatch.undo()
    monkeypatch.setattr(settings, "max_challenge_size_bytes", 10_000)

    # (d) Lock file mode is 0o600 and enforces exclusive flock across open file descriptions.
    with blob_publish_lock(settings.storage_dir):
        lock_path = tmp_dir / ".blob_publish.lock"
        assert stat.S_IMODE(lock_path.stat().st_mode) == 0o600
        fd2 = os.open(lock_path, os.O_RDONLY)
        try:
            with pytest.raises(BlockingIOError):
                fcntl.flock(fd2, fcntl.LOCK_EX | fcntl.LOCK_NB)
        finally:
            os.close(fd2)


def test_f02_sse_chunk_splits_custom_formats_long_flags_logs_and_timeline(
    app: object,
    member_client: tuple[TestClient, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import logging
    import queue
    import threading
    import uuid

    from fastapi import FastAPI
    from sqlalchemy import select

    from app.core.logging import JsonFormatter
    from app.db.models import Challenge, Job, TimelineEvent
    from app.jobs.backend import execute_persisted_job
    from app.services.timeline import record_timeline
    from app.uploads.storage import resolve_blob_path
    from engines.flags import extract_flag_candidates
    from runner.executor import ExecutionResult

    assert isinstance(app, FastAPI)
    cli, csrf = member_client
    settings = app.state.settings

    custom_regex = r"SEKRET_[0-9A-F]{16}"
    custom_tok = "SEKRET_" + "A1B2C3D4" + "E5F60718"
    default_tok = "CTF{" + "f02_split_" + "chunk_secret}"
    long_tok = "CTF{" + ("L" * 92) + "_END}"

    # Verify extraction across custom, default, and >600 KB window.
    extracted = extract_flag_candidates(
        f"noise {custom_tok} and {default_tok} and {long_tok}",
        custom_regex=custom_regex,
    )
    assert custom_tok in extracted
    assert default_tok in extracted
    assert long_tok in extracted

    far_tok = "CTF{" + "far_650kb_" + "offset}"
    far_text = ("X" * 620_000) + "\n" + far_tok + "\n"
    assert far_tok in extract_flag_candidates(far_text)

    ch_resp = cli.post(
        "/api/v1/challenges",
        json={"title": "F02Streaming", "category": "misc", "flag_format_regex": custom_regex},
        headers={"X-CSRF-Token": csrf},
    )
    assert ch_resp.status_code == 201
    ch_id = uuid.UUID(str(ch_resp.json()["id"]))

    up_resp = cli.post(
        f"/api/v1/challenges/{ch_id}/files",
        files={"file": ("sample.txt", b"hello target\n", "text/plain")},
        headers={"X-CSRF-Token": csrf},
    )
    assert up_resp.status_code == 201
    file_id = uuid.UUID(str(up_resp.json()["id"]))

    with app.state.session_factory() as db:
        ch = db.get(Challenge, ch_id)
        assert ch is not None
        owner_id = ch.created_by
        job1 = Job(
            challenge_id=ch_id,
            file_id=file_id,
            created_by=owner_id,
            tool_id="strings",
            worker_profile="offline",
            status="queued",
            params_json={},
            equivalent_cli="strings ./target_artifact",
            stdout_preview="",
            stderr_preview="",
            is_truncated=False,
        )
        job2 = Job(
            challenge_id=ch_id,
            file_id=file_id,
            created_by=owner_id,
            tool_id="strings",
            worker_profile="offline",
            status="queued",
            params_json={},
            equivalent_cli="strings ./target_artifact",
            stdout_preview="",
            stderr_preview="",
            is_truncated=False,
        )
        db.add_all([job1, job2])
        db.commit()
        job1_id = job1.id
        job2_id = job2.id

    def _run_failed_split(
        *,
        tool_id: str,
        params: object,
        blob_path: object,
        workdir_base: object,
        on_output_chunk: object = None,
        cancel_check: object = None,
    ) -> ExecutionResult:
        assert callable(on_output_chunk)
        full_stdout = f"prefix {custom_tok}\nmiddle {long_tok}\ntail {default_tok}"
        for ch_byte in full_stdout:
            on_output_chunk("stdout", ch_byte)
        for i in range(0, len(custom_tok), 3):
            on_output_chunk("stderr", custom_tok[i : i + 3])
        return ExecutionResult(
            status="failed",
            exit_code=2,
            stdout=full_stdout,
            stderr=custom_tok,
            is_truncated=False,
            error_message=f"Tool failed near {custom_tok} and {default_tok}",
        )

    monkeypatch.setattr("app.jobs.backend.run_tool_job", _run_failed_split)
    bus = app.state.job_event_bus
    sub_q1 = bus.subscribe(str(job1_id))
    cancel_flags: dict[str, threading.Event] = {}
    try:
        execute_persisted_job(
            job1_id,
            session_factory=app.state.session_factory,
            settings=settings,
            event_bus=bus,
            cancel_flags=cancel_flags,
        )
    finally:
        bus.unsubscribe(str(job1_id), sub_q1)

    sse_chunks_1: list[str] = []
    while True:
        try:
            ev = sub_q1.get_nowait()
        except queue.Empty:
            break
        sse_chunks_1.append(str(ev))
    joined_sse_1 = "\n".join(sse_chunks_1)
    for tok in (custom_tok, default_tok, long_tok):
        assert tok not in joined_sse_1

    # (ii) Newline-less stream ending in timed_out must fail closed and withhold incomplete trailing line.
    def _run_timeout_no_newline(
        *,
        tool_id: str,
        params: object,
        blob_path: object,
        workdir_base: object,
        on_output_chunk: object = None,
        cancel_check: object = None,
    ) -> ExecutionResult:
        assert callable(on_output_chunk)
        no_nl = f"partial_line_no_newline_{custom_tok}_end"
        for ch_byte in no_nl:
            on_output_chunk("stdout", ch_byte)
        return ExecutionResult(
            status="timed_out",
            exit_code=None,
            stdout=no_nl,
            stderr="",
            is_truncated=False,
            error_message=f"Timed out holding {custom_tok}",
        )

    monkeypatch.setattr("app.jobs.backend.run_tool_job", _run_timeout_no_newline)
    sub_q2 = bus.subscribe(str(job2_id))
    try:
        execute_persisted_job(
            job2_id,
            session_factory=app.state.session_factory,
            settings=settings,
            event_bus=bus,
            cancel_flags=cancel_flags,
        )
    finally:
        bus.unsubscribe(str(job2_id), sub_q2)

    sse_chunks_2: list[str] = []
    while True:
        try:
            ev = sub_q2.get_nowait()
        except queue.Empty:
            break
        sse_chunks_2.append(str(ev))
    joined_sse_2 = "\n".join(sse_chunks_2)
    assert custom_tok not in joined_sse_2
    assert "partial_line_no_newline" not in joined_sse_2
    assert "incomplete trailing line withheld" in joined_sse_2

    with app.state.session_factory() as db:
        for jid in (job1_id, job2_id):
            row = db.get(Job, jid)
            assert row is not None
            for tok in (custom_tok, default_tok, long_tok):
                assert tok not in row.stdout_preview
                assert tok not in row.stderr_preview
                assert tok not in (row.error_message or "")
            for art in row.artifacts:
                text = resolve_blob_path(settings.storage_dir, art.storage_relpath).read_text(
                    encoding="utf-8"
                )
                for tok in (custom_tok, default_tok, long_tok):
                    assert tok not in text

    # JsonFormatter log record scrubbing for registered custom format + default format.
    formatter = JsonFormatter()
    rec = logging.LogRecord(
        name="ctfforge.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="observed token %s and %s",
        args=(custom_tok, default_tok),
        exc_info=None,
    )
    formatted_log = formatter.format(rec)
    assert custom_tok not in formatted_log
    assert default_tok not in formatted_log

    # record_timeline scrubbing for custom brace-less challenge regex.
    with app.state.session_factory() as db:
        record_timeline(
            db,
            challenge_id=ch_id,
            actor_user_id=owner_id,
            event_type="test.custom_redact",
            summary=f"Summary saw {custom_tok}",
            details={"token": custom_tok, "nested": [default_tok]},
        )
        db.commit()
        tev = db.scalar(
            select(TimelineEvent).where(
                TimelineEvent.challenge_id == ch_id,
                TimelineEvent.event_type == "test.custom_redact",
            )
        )
        assert tev is not None
        assert custom_tok not in tev.summary
        assert custom_tok not in str(tev.details_json)
        assert default_tok not in str(tev.details_json)


def test_f12_migration_0006_upgrade_downgrade_and_postgres_jsonb_sql(
    tmp_path: object,
) -> None:
    import uuid
    from datetime import UTC, datetime
    from pathlib import Path

    import sqlalchemy as sa
    from alembic import command
    from alembic.config import Config
    from cryptography.fernet import Fernet
    from sqlalchemy.dialects import postgresql

    from app.core.crypto import VaultCipher

    assert isinstance(tmp_path, Path)
    backend_root = Path(__file__).resolve().parents[2]
    db_file = tmp_path / "f12_mig.db"
    db_url = f"sqlite:///{db_file}"

    cfg = Config(str(backend_root / "alembic.ini"))
    cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(cfg, "0005_phase5_findings_writeups")

    cipher = VaultCipher([Fernet.generate_key().decode("ascii")], "f12-test-hmac-secret")
    sample_flag = "CTF{" + "f12_vault_preserved}"
    enc_flag = cipher.encrypt(sample_flag)
    flag_hmac = cipher.compute_hmac(sample_flag)
    now = datetime.now(UTC)
    # Raw SQLite statements take a string. The typed SQLAlchemy insert below takes a datetime.
    sqlite_now = now.isoformat(" ")

    user_id = uuid.uuid4()
    chal_id = uuid.uuid4()
    file_id = uuid.uuid4()
    flag_id = uuid.uuid4()
    job_id = uuid.uuid4()
    run_id = uuid.uuid4()
    res_id = uuid.uuid4()

    engine = sa.create_engine(db_url)
    with engine.begin() as conn:
        conn.execute(
            sa.text(
                "INSERT INTO users (id, username, email, password_hash, role, is_active, "
                "failed_login_count, locked_until, last_login_at, created_at, updated_at) "
                "VALUES (:id, :u, NULL, :ph, :r, :act, 0, NULL, NULL, :c, :up)"
            ),
            {"id": user_id.hex, "u": "miguser", "ph": "hash", "r": "member", "act": True, "c": sqlite_now, "up": sqlite_now},
        )
        conn.execute(
            sa.text(
                "INSERT INTO challenges (id, title, slug, category, difficulty, points, event_name, "
                "description, flag_format_regex, remote_info, status, time_spent_seconds, "
                "created_by, archived_at, created_at, updated_at) "
                "VALUES (:id, :t, :s, :cat, :diff, NULL, NULL, :d, NULL, NULL, :st, 0, :cb, NULL, :c, :up)"
            ),
            {
                "id": chal_id.hex,
                "t": "MigChallenge",
                "s": "mig-challenge",
                "cat": "misc",
                "diff": "easy",
                "d": "desc",
                "st": "unsolved",
                "cb": user_id.hex,
                "c": sqlite_now,
                "up": sqlite_now,
            },
        )
        conn.execute(
            sa.text(
                "INSERT INTO challenge_files (id, challenge_id, parent_file_id, original_filename, "
                "sha256, md5, sha1, size_bytes, detected_mime, magic_description, storage_relpath, "
                "is_extracted_child, is_notable, uploaded_by, created_at) "
                "VALUES (:id, :cid, NULL, :fn, :s256, :md5, :s1, 10, :m, :md, :rp, 0, 0, :ub, :c)"
            ),
            {
                "id": file_id.hex,
                "cid": chal_id.hex,
                "fn": "a.bin",
                "s256": "0" * 64,
                "md5": "0" * 32,
                "s1": "0" * 40,
                "m": "application/octet-stream",
                "md": "data",
                "rp": "00/00/" + ("0" * 64) + ".bin",
                "ub": user_id.hex,
                "c": sqlite_now,
            },
        )
        conn.execute(
            sa.text(
                "INSERT INTO flags (id, challenge_id, value_encrypted, value_hmac, value_masked, "
                "status, source_type, source_ref_id, confirmed_by, confirmed_at, created_at) "
                "VALUES (:id, :cid, :ve, :vh, :vm, :st, :srt, NULL, NULL, NULL, :c)"
            ),
            {
                "id": flag_id.hex,
                "cid": chal_id.hex,
                "ve": enc_flag,
                "vh": flag_hmac,
                "vm": "CTF{***REDACTED***}",
                "st": "confirmed",
                "srt": "manual",
                "c": sqlite_now,
            },
        )
        conn.execute(
            sa.text(
                "INSERT INTO jobs (id, challenge_id, file_id, created_by, tool_id, worker_profile, "
                "status, params_json, equivalent_cli, exit_code, stdout_preview, stderr_preview, "
                "is_truncated, error_message, started_at, finished_at, created_at) "
                "VALUES (:id, :cid, :fid, :cb, :tid, :wp, :st, NULL, :cli, 0, :out, :err, 0, NULL, NULL, NULL, :c)"
            ),
            {
                "id": job_id.hex,
                "cid": chal_id.hex,
                "fid": file_id.hex,
                "cb": user_id.hex,
                "tid": "strings",
                "wp": "fast",
                "st": "succeeded",
                "cli": "strings a.bin",
                "out": f"found {sample_flag} in stdout",
                "err": "",
                "c": sqlite_now,
            },
        )
        conn.execute(
            sa.text(
                "INSERT INTO analysis_runs (id, challenge_id, file_id, job_id, status, summary_json, "
                "suggested_categories_json, notable_count, started_at, finished_at, created_at) "
                "VALUES (:id, :cid, :fid, NULL, :st, NULL, NULL, 1, NULL, NULL, :c)"
            ),
            {"id": run_id.hex, "cid": chal_id.hex, "fid": file_id.hex, "st": "completed", "c": sqlite_now},
        )
        ar_tbl_seed = sa.table(
            "analysis_results",
            sa.column("id", sa.Uuid(as_uuid=True)),
            sa.column("run_id", sa.Uuid(as_uuid=True)),
            sa.column("section", sa.String()),
            sa.column("severity", sa.String()),
            sa.column("title", sa.String()),
            sa.column("payload_json", sa.JSON()),
            sa.column("created_at", sa.DateTime(timezone=True)),
        )
        conn.execute(
            ar_tbl_seed.insert().values(
                id=res_id,
                run_id=run_id,
                section="flags",
                severity="high",
                title="leak",
                payload_json={"candidates": [sample_flag], "sample": f"saw {sample_flag}"},
                created_at=now,
            )
        )
    engine.dispose()

    command.upgrade(cfg, "0006_security_hardening_1")

    engine2 = sa.create_engine(db_url)
    with engine2.connect() as conn:
        job_out = conn.execute(sa.text("SELECT stdout_preview FROM jobs")).scalar_one()
        ar_payload = conn.execute(sa.text("SELECT payload_json FROM analysis_results")).scalar_one()
        stored_enc = conn.execute(sa.text("SELECT value_encrypted FROM flags")).scalar_one()
    engine2.dispose()

    assert sample_flag not in str(job_out)
    assert sample_flag not in str(ar_payload)
    assert cipher.decrypt(str(stored_enc)) == sample_flag

    command.downgrade(cfg, "0005_phase5_findings_writeups")
    command.upgrade(cfg, "0006_security_hardening_1")

    # Verify PortableJSON typed sa.update compiles cleanly for PostgreSQL JSONB.
    portable_json = sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql")
    ar_pg = sa.table(
        "analysis_results",
        sa.column("id", sa.Uuid(as_uuid=True)),
        sa.column("payload_json", portable_json),
    )
    pg_stmt = ar_pg.update().where(ar_pg.c.id == res_id).values(payload_json={"candidates": ["***REDACTED***"]})
    compiled_pg = pg_stmt.compile(dialect=postgresql.dialect())
    assert "UPDATE analysis_results SET payload_json" in str(compiled_pg)
    assert compiled_pg.params


def test_f06_lockout_no_extension_decay_and_case_insensitive_username(
    app: object,
    client: TestClient,
) -> None:
    from datetime import timedelta

    from fastapi import FastAPI
    from sqlalchemy import select

    from app.db.base import utc_now
    from app.db.models import User

    assert isinstance(app, FastAPI)
    max_attempts = int(app.state.settings.login_rate_limit_attempts)
    window_secs = int(app.state.settings.login_rate_limit_window_seconds)

    locked_until_initial = None
    fail_count_initial = 0
    for _ in range(max_attempts + 2):
        resp = client.post(
            "/api/v1/auth/login",
            json={"username": "member", "password": "WrongPassword!1"},
        )
        with app.state.session_factory() as db:
            user = db.scalar(select(User).where(User.username == "member"))
            assert user is not None
            if user.locked_until is not None and user.locked_until > utc_now():
                locked_until_initial = user.locked_until
                fail_count_initial = user.failed_login_count
                break

    assert locked_until_initial is not None
    assert fail_count_initial >= 1

    # Additional attempts using mixed-case/padded username while locked must return 429
    # and must NOT extend locked_until or increment failed_login_count.
    for variant in ("MEMBER", "Member", " member "):
        r_locked = client.post(
            "/api/v1/auth/login",
            json={"username": variant, "password": "WrongPassword!2"},
        )
        assert r_locked.status_code == 429
        with app.state.session_factory() as db:
            user = db.scalar(select(User).where(User.username == "member"))
            assert user is not None
            assert user.failed_login_count == fail_count_initial
            assert user.locked_until == locked_until_initial

    # Case-insensitive bucket sharing in LoginRateLimiter as well: reset via uppercase clears lowercase too.
    limiter = app.state.login_rate_limiter
    assert limiter.is_limited("testclient", "member") is True
    assert limiter.is_limited("testclient", "MEMBER") is True
    assert limiter.is_limited("testclient", " member ") is True

    # Once locked_until expires, the next failed login resets failed_login_count to 1 cleanly.
    with app.state.session_factory() as db:
        user = db.scalar(select(User).where(User.username == "member"))
        assert user is not None
        user.locked_until = utc_now() - timedelta(seconds=10)
        db.commit()
    limiter.reset_for_user("testclient", "MEMBER")
    assert limiter.is_limited("testclient", "member") is False

    r_after_expiry = client.post(
        "/api/v1/auth/login",
        json={"username": "Member", "password": "WrongPassword!3"},
    )
    assert r_after_expiry.status_code == 401
    with app.state.session_factory() as db:
        user = db.scalar(select(User).where(User.username == "member"))
        assert user is not None
        assert user.locked_until is None
        assert user.failed_login_count == 1

        # Stale failed_login_count older than window decays back to 0 before recording 1 new failure.
        user.updated_at = utc_now() - timedelta(seconds=window_secs + 30)
        db.commit()
    limiter.reset_for_user("testclient", "member")

    r_decayed = client.post(
        "/api/v1/auth/login",
        json={"username": "member", "password": "WrongPassword!4"},
    )
    assert r_decayed.status_code == 401
    with app.state.session_factory() as db:
        user = db.scalar(select(User).where(User.username == "member"))
        assert user is not None
        assert user.failed_login_count == 1
        assert user.locked_until is None


def test_f03_mandatory_user_and_f07_sqlite_wal_shm_and_tmp_modes(
    app: object,
    member_client: tuple[TestClient, str],
    tmp_path: object,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import stat
    import uuid
    from pathlib import Path

    import sqlalchemy as sa
    from fastapi import FastAPI

    from app.db.base import Base
    from app.db.session import build_engine
    from app.services.challenges import get_challenge_or_404
    from app.uploads.storage import StagedUpload, StoredBlob, publish_staged_blob_locked

    assert isinstance(app, FastAPI)
    assert isinstance(tmp_path, Path)
    cli, csrf = member_client

    # F-03: calling get_challenge_or_404 without mandatory `user` raises TypeError.
    with app.state.session_factory() as db:
        with pytest.raises(TypeError):
            get_challenge_or_404(db, uuid.uuid4())  # type: ignore[call-arg]

    # F-07: SQLite DB, -wal, and -shm files created/enforced with 0o600 permissions.
    db_dir = tmp_path / "wal_perm_dir"
    db_path = db_dir / "perm.db"
    eng = build_engine(f"sqlite:///{db_path}")
    try:
        Base.metadata.create_all(bind=eng)
        assert db_path.exists()
        assert stat.S_IMODE(db_path.stat().st_mode) == 0o600
        with eng.begin() as conn:
            conn.execute(
                sa.text("INSERT INTO tags (id, name, color) VALUES (:i, :n, :c)"),
                {"i": uuid.uuid4().hex, "n": "permtest", "c": "slate"},
            )
            wal_path = Path(f"{db_path}-wal")
            shm_path = Path(f"{db_path}-shm")
            assert wal_path.exists()
            assert stat.S_IMODE(wal_path.stat().st_mode) == 0o600
            if shm_path.exists():
                assert stat.S_IMODE(shm_path.stat().st_mode) == 0o600
    finally:
        eng.dispose()

    # F-07: staged upload `.part` file created with 0o600 permissions.
    ch_id = cli.post(
        "/api/v1/challenges",
        json={"title": "TmpPartMode", "category": "misc"},
        headers={"X-CSRF-Token": csrf},
    ).json()["id"]

    observed_modes: list[int] = []

    def _inspect_and_publish(staged: StagedUpload, storage_dir: Path) -> tuple[StoredBlob, bool]:
        observed_modes.append(stat.S_IMODE(staged.tmp_path.stat().st_mode))
        return publish_staged_blob_locked(staged, storage_dir)

    monkeypatch.setattr("app.api.v1.challenges.publish_staged_blob_locked", _inspect_and_publish)
    up = cli.post(
        f"/api/v1/challenges/{ch_id}/files",
        files={"file": ("modecheck.bin", b"0600_part_file_check", "application/octet-stream")},
        headers={"X-CSRF-Token": csrf},
    )
    assert up.status_code == 201
    assert observed_modes == [0o600]


def test_f04_hardening3_char_class_mismatches_and_isolated_process_timeout() -> None:
    import re

    # Confirm runtime engine flags include re.ASCII on compiled expressions
    compiled_digits = validate_safe_flag_regex(r"FLAG_\d{4}_[a-f0-9]{4}")
    assert compiled_digits.flags & re.ASCII
    # Arabic-Indic digits (\u0661) must NOT match \d under re.ASCII
    assert compiled_digits.search("FLAG_\u0661\u0662\u0663\u0664_abcd") is None

    # Positive class containing escaped dash vs invalid ranges
    dash_rx = validate_safe_flag_regex(r"MYCTF\{[a-z\-]{4,16}\}")
    assert dash_rx.match("MYCTF{abc-def}") is not None
    _run_regex_isolated(r"MYCTF\{[a-z\-]{4,16}\}", "MYCTF{" + ("a" * 200_000), timeout_seconds=2.0)

    # Confirm rejected audit patterns also reject literal '[' or chained '-' inside [...]
    for bad in (
        r"CTF\{[a-z[]+\}",
        r"CTF\{[a-zA-Z0-9-]+\}",
        r"CTF\{[0-9-a]+\}",
        r"CTF\{[a-\d]+\}",
        r"CTF\{[-a]+\}",
        r"CTF\{[^\n]+\}",
        r"CTF\{\w+[0-9]+\}",
    ):
        with pytest.raises(ValueError):
            validate_safe_flag_regex(bad)


def test_f02_hardening3_embedded_flags_boundary_straddle_http_sse_and_audit_target_id(
    app: object,
    member_client: tuple[TestClient, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import threading
    import uuid

    from fastapi import FastAPI
    from sqlalchemy import select

    from app.db.models import AuditLog, Challenge, Job, TimelineEvent
    from app.jobs.backend import execute_persisted_job
    from app.services.audit import log_audit
    from app.services.timeline import record_timeline
    from engines.flags import extract_flag_candidates, redact_flags_in_text
    from runner.executor import ExecutionResult

    assert isinstance(app, FastAPI)
    cli, csrf = member_client
    settings = app.state.settings

    alnum_prefix_flag = "AAAAACTF{" + "alnum_prefix_flag_77}"
    underscore_prefix_flag = "prefix_FLAG{" + "underscore_prefix_88}"
    raw_ctf_tok = "CTF{" + "alnum_prefix_flag_77}"
    raw_flag_tok = "FLAG{" + "underscore_prefix_88}"
    custom_regex = r"SEKRET_[0-9A-F]{16}"
    custom_tok = "SEKRET_" + "CAFE" + "BABE12345678"

    # (a) Default extraction and redaction catch embedded flags immediately after alnum/underscore.
    extracted = extract_flag_candidates(f"{alnum_prefix_flag} {underscore_prefix_flag}")
    assert raw_ctf_tok in extracted
    assert raw_flag_tok in extracted

    red_embedded = redact_flags_in_text(f"{alnum_prefix_flag} {underscore_prefix_flag}")
    assert "alnum_prefix_flag_77" not in red_embedded
    assert "underscore_prefix_88" not in red_embedded
    assert "CTF{***REDACTED***}" in red_embedded
    assert "FLAG{***REDACTED***}" in red_embedded

    # (b) JsonFormatter scrubs embedded flags and custom formats.
    fmt = JsonFormatter()
    rec = logging.LogRecord(
        name="ctfforge.h3",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="embedded=%s custom=%s",
        args=(alnum_prefix_flag, custom_tok),
        exc_info=None,
    )
    log_str = fmt.format(rec)
    assert "alnum_prefix_flag_77" not in log_str

    # (c) Audit log redacts sensitive target_id directly and via login HTTP route.
    with app.state.session_factory() as db:
        ev = log_audit(db, action="test.target", target_type="flag_ref", target_id=alnum_prefix_flag)
        db.commit()
        assert "alnum_prefix_flag_77" not in (ev.target_id or "")
        assert "[REDACTED]" in (ev.target_id or "")

    with TestClient(app) as anon:
        anon.post("/api/v1/auth/login", json={"username": alnum_prefix_flag, "password": "BadPassword1!"})
    with app.state.session_factory() as db:
        login_audits = db.scalars(
            select(AuditLog).where(AuditLog.action == "auth.login.failed")
        ).all()
        assert any("[REDACTED]" in (a.target_id or "") for a in login_audits)
        for a in login_audits:
            assert "alnum_prefix_flag_77" not in (a.target_id or "")

    # Challenge with custom regex + file for timeline and real HTTP SSE tests.
    ch_resp = cli.post(
        "/api/v1/challenges",
        json={"title": "H3Streaming", "category": "misc", "flag_format_regex": custom_regex},
        headers={"X-CSRF-Token": csrf},
    )
    assert ch_resp.status_code == 201
    ch_id = uuid.UUID(str(ch_resp.json()["id"]))

    up_resp = cli.post(
        f"/api/v1/challenges/{ch_id}/files",
        files={"file": ("h3.bin", b"hello_h3\n", "text/plain")},
        headers={"X-CSRF-Token": csrf},
    )
    assert up_resp.status_code == 201
    file_id = uuid.UUID(str(up_resp.json()["id"]))

    # Record timeline with embedded flag
    with app.state.session_factory() as db:
        ch = db.get(Challenge, ch_id)
        assert ch is not None
        owner_id = ch.created_by
        record_timeline(
            db,
            challenge_id=ch_id,
            actor_user_id=owner_id,
            event_type="h3.embedded",
            summary=f"Found {underscore_prefix_flag}",
            details={"embed": alnum_prefix_flag, "custom": custom_tok},
        )
        db.commit()
        tev = db.scalar(
            select(TimelineEvent).where(
                TimelineEvent.challenge_id == ch_id,
                TimelineEvent.event_type == "h3.embedded",
            )
        )
        assert tev is not None
        assert "underscore_prefix_88" not in tev.summary
        assert "alnum_prefix_flag_77" not in str(tev.details_json)
        assert custom_tok not in str(tev.details_json)

        def _make_job() -> uuid.UUID:
            j = Job(
                challenge_id=ch_id,
                file_id=file_id,
                created_by=owner_id,
                tool_id="strings",
                worker_profile="offline",
                status="queued",
                params_json={},
                equivalent_cli="strings ./target_artifact",
                stdout_preview="",
                stderr_preview="",
                is_truncated=False,
            )
            db.add(j)
            db.commit()
            return j.id

        j_straddle_id = _make_job()
        j_live_http_id = _make_job()
        j_cancel_id = _make_job()

    # (d) Real HTTP GET /api/v1/jobs/{job_id}/stream on live streaming job (multi-chunk, >262KB line, embedded, custom).
    bus = app.state.job_event_bus
    orig_subscribe = bus.subscribe
    subscribed_ev = threading.Event()
    worker_started_ev = threading.Event()

    def _signaling_subscribe(jid: str) -> object:
        q = orig_subscribe(jid)
        if jid == str(j_live_http_id):
            subscribed_ev.set()
        return q

    monkeypatch.setattr(bus, "subscribe", _signaling_subscribe)

    def _run_live_http_job(**kwargs: object) -> ExecutionResult:
        cb = kwargs["on_output_chunk"]
        assert callable(cb)
        worker_started_ev.set()
        assert subscribed_ev.wait(timeout=3.0), "HTTP SSE subscriber did not attach in time"

        # 1) Arbitrary chunk splits across custom, embedded, and default flags + >256KB line with newline
        big_line = ("A" * 280_000) + f" {alnum_prefix_flag} {custom_tok}\n"
        split_tail = f"mid_{underscore_prefix_flag}_no_newline_flush"
        for i in range(0, len(big_line), 65_537):
            cb("stdout", big_line[i : i + 65_537])
        for i in range(0, len(split_tail), 5):
            cb("stdout", split_tail[i : i + 5])
        for ch_b in custom_tok:
            cb("stderr", ch_b)

        return ExecutionResult(
            status="succeeded",
            exit_code=0,
            stdout=big_line + split_tail,
            stderr=custom_tok,
            is_truncated=False,
        )

    monkeypatch.setattr("app.jobs.backend.run_tool_job", _run_live_http_job)
    worker_t = threading.Thread(
        target=execute_persisted_job,
        args=(j_live_http_id,),
        kwargs={
            "session_factory": app.state.session_factory,
            "settings": settings,
            "event_bus": bus,
            "cancel_flags": {},
        },
        daemon=True,
    )
    worker_t.start()
    assert worker_started_ev.wait(timeout=3.0)

    http_sse_live = cli.get(f"/api/v1/jobs/{j_live_http_id}/stream")
    worker_t.join(timeout=5.0)
    assert http_sse_live.status_code == 200
    assert "text/event-stream" in http_sse_live.headers.get("content-type", "")
    assert "alnum_prefix_flag_77" not in http_sse_live.text
    assert "underscore_prefix_88" not in http_sse_live.text
    assert custom_tok not in http_sse_live.text
    assert "***REDACTED***" in http_sse_live.text

    # Replaying the completed job via HTTP SSE must also redact all flags.
    http_sse_replay = cli.get(f"/api/v1/jobs/{j_live_http_id}/stream")
    assert http_sse_replay.status_code == 200
    assert "alnum_prefix_flag_77" not in http_sse_replay.text
    assert "underscore_prefix_88" not in http_sse_replay.text
    assert custom_tok not in http_sse_replay.text
    assert "***REDACTED***" in http_sse_replay.text

    # (e) Boundary straddle >262_144 chars without newline must fail closed with zero partial prefix emitted.
    monkeypatch.setattr(bus, "subscribe", orig_subscribe)
    straddle_prefix = "CTF{straddle_bound_"
    straddle_suffix = "secret_9911}"
    straddle_full = straddle_prefix + straddle_suffix

    def _run_boundary_straddle(**kwargs: object) -> ExecutionResult:
        cb = kwargs["on_output_chunk"]
        assert callable(cb)
        part1 = "B" * 200_000
        part2 = ("C" * (262_144 - 200_000 - len("CTF{strad"))) + straddle_prefix
        part3 = straddle_suffix + ("D" * 1024)
        cb("stdout", part1)
        cb("stdout", part2)
        cb("stdout", part3)
        return ExecutionResult(
            status="succeeded",
            exit_code=0,
            stdout=part1 + part2 + part3,
            stderr="",
            is_truncated=False,
        )

    monkeypatch.setattr("app.jobs.backend.run_tool_job", _run_boundary_straddle)
    q_straddle = bus.subscribe(str(j_straddle_id))
    try:
        execute_persisted_job(
            j_straddle_id,
            session_factory=app.state.session_factory,
            settings=settings,
            event_bus=bus,
            cancel_flags={},
        )
    finally:
        bus.unsubscribe(str(j_straddle_id), q_straddle)

    straddle_events = []
    while not q_straddle.empty():
        straddle_events.append(str(q_straddle.get_nowait()))
    joined_straddle = "\n".join(straddle_events)
    assert "exceeded 262144-byte SSE safety buffer" in joined_straddle
    assert straddle_prefix not in joined_straddle
    assert "CTF{strad" not in joined_straddle
    assert straddle_full not in joined_straddle

    # (f) Client cancellation / exception mid-stream preserves complete lines (scrubbed) and withholds incomplete trailing line.
    cancel_flags: dict[str, threading.Event] = {}
    cancel_tok = "CTF{" + "cancel_mid_stream_secret}"
    complete_before_cancel = "CTF{" + "complete_before_exc_11}"

    def _run_cancelled_exception(**kwargs: object) -> ExecutionResult:
        cb = kwargs["on_output_chunk"]
        assert callable(cb)
        cb("stdout", f"complete_{complete_before_cancel}\npartial_{cancel_tok}_no_nl")
        cancel_flags[str(j_cancel_id)].set()
        raise RuntimeError(f"aborted with {custom_tok}")

    monkeypatch.setattr("app.jobs.backend.run_tool_job", _run_cancelled_exception)
    q_cancel = bus.subscribe(str(j_cancel_id))
    try:
        execute_persisted_job(
            j_cancel_id,
            session_factory=app.state.session_factory,
            settings=settings,
            event_bus=bus,
            cancel_flags=cancel_flags,
        )
    finally:
        bus.unsubscribe(str(j_cancel_id), q_cancel)

    cancel_events = []
    while not q_cancel.empty():
        cancel_events.append(str(q_cancel.get_nowait()))
    joined_cancel = "\n".join(cancel_events)
    assert "complete_before_exc_11" not in joined_cancel
    assert "cancel_mid_stream_secret" not in joined_cancel
    assert "partial_" not in joined_cancel
    assert "incomplete trailing line withheld" in joined_cancel
    assert custom_tok not in joined_cancel
    assert "***REDACTED***" in joined_cancel
    cancel_http = cli.get(f"/api/v1/jobs/{j_cancel_id}/stream")
    assert cancel_http.status_code == 200
    assert cancel_http.text.find("cancel_mid_stream_secret") == -1
    assert custom_tok not in cancel_http.text


def test_f07_hardening3_recursive_storage_permissions_and_symlink_safety(tmp_path: Path) -> None:
    import os

    from app.config import RunMode, Settings
    from app.main import _enforce_private_permissions

    outside_dir = tmp_path / "outside_dir"
    outside_dir.mkdir(mode=0o755)
    os.chmod(outside_dir, 0o755)
    outside_file = outside_dir / "outside_keep.txt"
    outside_file.write_text("keep", encoding="utf-8")
    os.chmod(outside_file, 0o644)

    outside_single = tmp_path / "outside_single.txt"
    outside_single.write_text("untouched", encoding="utf-8")
    os.chmod(outside_single, 0o644)

    storage_dir = tmp_path / "blobs"
    workdir_dir = tmp_path / "work"
    storage_dir.mkdir(mode=0o755)
    os.chmod(storage_dir, 0o755)
    sub1 = storage_dir / "ab"
    sub2 = sub1 / "nested"
    sub2.mkdir(parents=True)
    os.chmod(sub1, 0o775)
    os.chmod(sub2, 0o775)
    f1 = sub1 / "blob1.bin"
    f2 = sub2 / "blob2.bin"
    f1.write_bytes(b"blob1")
    f2.write_bytes(b"blob2")
    os.chmod(f1, 0o664)
    os.chmod(f2, 0o644)

    workdir_dir.mkdir(mode=0o755)
    os.chmod(workdir_dir, 0o755)
    wf = workdir_dir / "tmp_work.txt"
    wf.write_text("w", encoding="utf-8")
    os.chmod(wf, 0o644)

    # Symlinks inside storage_dir pointing outside must NOT be followed or modified.
    os.symlink(outside_dir, storage_dir / "sym_dir")
    os.symlink(outside_single, sub1 / "sym_file")

    cfg = Settings(
        run_mode=RunMode.TEST,
        secret_key="a" * 48,
        encryption_keys=["vCOIKcalh5APUnkTqxQpjX7fiAOlGPFR9Nf_DgfXCD4="],
        database_url="sqlite:///:memory:",
        storage_dir=storage_dir,
        workdir_dir=workdir_dir,
    )
    _enforce_private_permissions(cfg)

    assert stat.S_IMODE(storage_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE(sub1.stat().st_mode) == 0o700
    assert stat.S_IMODE(sub2.stat().st_mode) == 0o700
    assert stat.S_IMODE(workdir_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE(f1.stat().st_mode) == 0o600
    assert stat.S_IMODE(f2.stat().st_mode) == 0o600
    assert stat.S_IMODE(wf.stat().st_mode) == 0o600

    # Outside symlink targets remain untouched.
    assert stat.S_IMODE(outside_dir.stat().st_mode) == 0o755
    assert stat.S_IMODE(outside_file.stat().st_mode) == 0o644
    assert stat.S_IMODE(outside_single.stat().st_mode) == 0o644


def test_h3_new_01_cumulative_repetition_and_work_budget() -> None:
    """H3-NEW-01: Bound cumulative repetition work, quantified/class counts, and fixed prefixes."""
    rejected_patterns = (
        # Exact H3-NEW-01 audit PoC (length 251 <= 256, previously bypassed is_variable)
        "[a-z]{256}" * 25 + "!",
        # Leading fixed/variable quantified or character-class atoms
        "[a-z]{256}!",
        r"a{200}!",
        r"[a-z]{4}!",
        # Many individually small fixed repetitions exceeding cumulative budget or quantified count
        r"CTF\{" + r"[a-z]{32}" * 9 + r"\}",
        r"CTF\{" + r"_[a-z]{30}" * 9 + r"\}",
        r"a:" + r"a{4}:" * 12 + "!",
        r"CTF\{" + "x[0-9]" * 10 + r"\}",
        # Nested non-alternation groups exceeding cumulative work budget (265 > 256)
        r"CTF\{([a-z]{100}([0-9]{100}([a-f]{60})))\}",
        # Repeated groups remain prohibited
        r"CTF\{([a-z]{16}){2}\}",
        # Boundary just above cumulative work budget (257 > 256, and 262 > 256)
        r"CTF\{[a-z]{252}\}",
        r"CTF\{[a-z]{128}_[0-9]{128}\}",
        # Excessive unquantified character-class sequences
        r"\d" * 127 + "!",
        "[a-z]" * 50 + "!",
        "1" + r"\d" * 120 + "!",
    )
    for pat in rejected_patterns:
        assert compile_safe_flag_regex(pat) is None, f"Should have rejected: {pat}"
        with pytest.raises(ValueError):
            validate_safe_flag_regex(pat)

    # Exact-at-budget pattern (cost 256) and nested group within budget (255) must pass fast
    exact_budget = r"CTF\{[a-z]{251}\}"
    compiled_exact = validate_safe_flag_regex(exact_budget)
    assert compiled_exact.search("CTF{" + ("a" * 251) + "}") is not None
    _run_regex_isolated(exact_budget, ("CTF{" + ("a" * 250)) * 10_000, timeout_seconds=2.0)

    nested_ok = r"CTF\{([a-z]{100}([0-9]{100}([a-f]{50})))\}"
    assert validate_safe_flag_regex(nested_ok).search("CTF{" + ("a" * 100) + ("1" * 100) + ("f" * 50) + "}") is not None
    _run_regex_isolated(nested_ok, ("CTF{" + ("a" * 100) + ("1" * 99)) * 4_000, timeout_seconds=2.0)

    uuid_pat = r"FLAG\{[0-9a-f]{8}\-[0-9a-f]{4}\-[0-9a-f]{4}\-[0-9a-f]{4}\-[0-9a-f]{12}\}"
    assert validate_safe_flag_regex(uuid_pat).search("FLAG{01234567-89ab-cdef-0123-456789abcdef}") is not None
    _run_regex_isolated(
        uuid_pat,
        ("FLAG{01234567-89ab-cdef-0123-" + ("a" * 11)) * 40_000,
        timeout_seconds=2.0,
    )

    multi_hex_pat = r"CTF\{[a-z]{120}_[0-9]{120}\}"
    assert validate_safe_flag_regex(multi_hex_pat).search("CTF{" + ("a" * 120) + "_" + ("1" * 120) + "}") is not None
    _run_regex_isolated(
        multi_hex_pat,
        ("CTF{" + ("a" * 120) + "_" + ("1" * 119)) * 5_000,
        timeout_seconds=2.0,
    )


def test_h3_new_02_ascii_only_quantifier_digits() -> None:
    """H3-NEW-02: Reject non-ASCII Unicode decimal digits in regex quantifiers."""
    for ok_pat in (r"CTF\{[a-z]{4}\}", r"CTF\{[a-z]{4,16}\}", r"CTF\{[a-z]{1,}\}"):
        assert compile_safe_flag_regex(ok_pat) is not None
        assert validate_safe_flag_regex(ok_pat) is not None

    unicode_digit_patterns = (
        "CTF\\{a{\u0661,\u0665}\\}",
        "CTF\\{a{\u0664}\\}",
        "CTF\\{a{\u0661,}\\}",
        "CTF\\{a{1,\u0665}\\}",
        "CTF\\{a{\u0967,\u096b}\\}",
        "CTF\\{a{\uff11,\uff15}\\}",
    )
    for bad_pat in unicode_digit_patterns:
        assert compile_safe_flag_regex(bad_pat) is None, f"Should have rejected Unicode digits: {bad_pat}"
        with pytest.raises(ValueError):
            validate_safe_flag_regex(bad_pat)


def test_h3_new_03_truncation_boundary_redaction_and_live_http_sse(
    app: object,
    member_client: tuple[TestClient, str],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """H3-NEW-03: Fail closed on truncated trailing lines across executor, previews, artifacts, and HTTP SSE."""
    import sys
    import threading
    import uuid

    from fastapi import FastAPI

    from app.db.models import Flag, Job
    from app.jobs.backend import execute_persisted_job
    from app.uploads.storage import resolve_blob_path
    from runner.executor import ExecutionResult, TRUNCATED_LINE_NOTICE

    assert isinstance(app, FastAPI)
    cli, csrf = member_client
    settings = app.state.settings

    def _run_py(py_code: str, *, max_bytes: int, on_chunk: object = None) -> ExecutionResult:
        return execute_argv(
            [sys.executable, "-c", py_code],
            cwd=tmp_path,
            limits=ResourceLimits(
                wall_timeout_seconds=5,
                cpu_seconds=5,
                memory_mb=512,
                fsize_mb=8,
                max_output_bytes=max_bytes,
            ),
            on_output_chunk=on_chunk,  # type: ignore[arg-type]
        )

    # 1) Flag starting before cap and cut mid-flag (beginning, middle, end of truncated line)
    r_beg = _run_py(
        'import sys; sys.stdout.buffer.write(b"safe_hdr\\nCTF{cut_at_start_secret_1111}\\n")',
        max_bytes=22,
    )
    assert r_beg.is_truncated is True
    assert r_beg.stdout_truncated is True
    assert r_beg.stderr_truncated is False
    assert "safe_hdr\n" in r_beg.stdout
    assert "CTF{cut" not in r_beg.stdout
    assert "secret_1111" not in r_beg.stdout
    assert len(r_beg.stdout.encode("utf-8")) <= 22

    r_mid = _run_py(
        'import sys; sys.stdout.buffer.write(b"mid_hdr\\naaa CTF{cut_in_middle_2222} zzz\\n")',
        max_bytes=25,
    )
    assert r_mid.is_truncated is True
    assert "mid_hdr\n" in r_mid.stdout
    assert "CTF{cut" not in r_mid.stdout
    assert len(r_mid.stdout.encode("utf-8")) <= 25

    r_end = _run_py(
        'import sys; sys.stdout.buffer.write(b"end_hdr\\npad FLAG{cut_at_end_3333}\\n")',
        max_bytes=24,
    )
    assert r_end.is_truncated is True
    assert "end_hdr\n" in r_end.stdout
    assert "FLAG{cut" not in r_end.stdout
    assert len(r_end.stdout.encode("utf-8")) <= 24

    # 2) Cap immediately BEFORE \n (LF), and between \r and \n (CRLF)
    r_before_lf = _run_py(
        'import sys; sys.stdout.buffer.write(b"hdr_lf\\nCTF{just_before_lf_4444}\\n")',
        max_bytes=31,
    )
    assert r_before_lf.is_truncated is True
    assert "hdr_lf\n" in r_before_lf.stdout
    assert "CTF{just" not in r_before_lf.stdout
    assert "4444" not in r_before_lf.stdout

    r_between_crlf = _run_py(
        'import sys; sys.stdout.buffer.write(b"hdr_crlf\\r\\nCTF{between_crlf_5555}\\r\\n")',
        max_bytes=33,
    )
    assert r_between_crlf.is_truncated is True
    assert "hdr_crlf\r\n" in r_between_crlf.stdout
    assert "CTF{between" not in r_between_crlf.stdout

    # 3) Cap immediately AFTER \n (LF & CRLF): complete line kept cleanly, subsequent line dropped
    r_after_lf = _run_py(
        'import sys; sys.stdout.buffer.write(b"complete_lf CTF{kept_complete_6666}\\nNEXT_DROP\\n")',
        max_bytes=36,
    )
    assert r_after_lf.is_truncated is True
    assert r_after_lf.stdout == "complete_lf CTF{kept_complete_6666}\n"
    assert "NEXT_DROP" not in r_after_lf.stdout

    r_after_crlf = _run_py(
        'import sys; sys.stdout.buffer.write(b"complete_crlf CTF{kept_crlf_7777}\\r\\nNEXT_DROP\\r\\n")',
        max_bytes=37,
    )
    assert r_after_crlf.is_truncated is True
    assert r_after_crlf.stdout == "complete_crlf CTF{kept_crlf_7777}\r\n"
    assert "NEXT_DROP" not in r_after_crlf.stdout

    # 4) Single newline-less line exceeding cap fails closed (respects max_bytes)
    r_no_nl_120 = _run_py(
        'import sys; sys.stdout.buffer.write(b"CTF{no_newline_secret_8888}_" + b"X" * 200)',
        max_bytes=120,
    )
    assert r_no_nl_120.is_truncated is True
    assert r_no_nl_120.stdout == TRUNCATED_LINE_NOTICE
    assert "CTF{" not in r_no_nl_120.stdout
    assert len(r_no_nl_120.stdout.encode("utf-8")) <= 120

    r_no_nl_small = _run_py(
        'import sys; sys.stdout.buffer.write(b"CTF{no_newline_small_8888}_" + b"X" * 200)',
        max_bytes=32,
    )
    assert r_no_nl_small.is_truncated is True
    assert r_no_nl_small.stdout == ""
    assert "CTF{" not in r_no_nl_small.stdout

    # 5) Cut flag in stderr while stdout completes cleanly
    r_stderr_cut = _run_py(
        (
            "import os, sys, time; "
            'os.write(1, b"clean_stdout\\n"); os.close(1); '
            "time.sleep(0.05); "
            'sys.stderr.buffer.write(b"err_hdr\\nFLAG{stderr_cut_secret_999}\\n")'
        ),
        max_bytes=35,
    )
    assert r_stderr_cut.is_truncated is True
    assert r_stderr_cut.stderr_truncated is True
    assert r_stderr_cut.stdout_truncated is False
    assert r_stderr_cut.stdout == "clean_stdout\n"
    assert "err_hdr\n" in r_stderr_cut.stderr
    assert "FLAG{stderr" not in r_stderr_cut.stderr
    assert "secret_999" not in r_stderr_cut.stderr

    # 6) Multi-byte UTF-8 boundary and 4096-byte pipe-chunk straddle
    r_utf8_cut = _run_py(
        (
            "import sys; "
            'sys.stdout.buffer.write("ok_café_🔥\\ncut_café_🔥_CTF{utf8_cut_secret}\\n".encode("utf-8"))'
        ),
        max_bytes=25,
    )
    assert r_utf8_cut.is_truncated is True
    assert "\ufffd" not in r_utf8_cut.stdout
    assert "ok_café_🔥\n" in r_utf8_cut.stdout
    assert "cut_caf" not in r_utf8_cut.stdout
    assert "CTF{" not in r_utf8_cut.stdout

    emitted_chunks: list[str] = []
    r_4096_utf8 = _run_py(
        (
            "import sys; "
            'sys.stdout.buffer.write(b"A" * 4094 + "🔥\\n".encode("utf-8") + b"B" * 200 + b"CTF{chunk_cut}\\n")'
        ),
        max_bytes=4150,
        on_chunk=lambda _s, txt: emitted_chunks.append(txt),
    )
    assert r_4096_utf8.is_truncated is True
    assert "\ufffd" not in r_4096_utf8.stdout
    assert "\ufffd" not in "".join(emitted_chunks)
    assert "🔥\n" in r_4096_utf8.stdout
    assert "🔥\n" in "".join(emitted_chunks)
    assert "CTF{chunk" not in r_4096_utf8.stdout

    # Part B: End-to-end execute_persisted_job + real execute_argv + live HTTP SSE + replay + artifacts
    custom_regex = r"SEKRET_[0-9A-F]{16}"
    full_stdout_flag = "CTF{" + "full_stdout_111}"
    custom_tok = "SEKRET_" + "DEAD" + "BEEF12345678"
    stderr_tok = "FLAG{" + "stderr_secret_222}"

    ch_id = uuid.UUID(
        str(
            cli.post(
                "/api/v1/challenges",
                json={"title": "H4TruncSSE", "category": "misc", "flag_format_regex": custom_regex},
                headers={"X-CSRF-Token": csrf},
            ).json()["id"]
        )
    )
    file_id = uuid.UUID(
        str(
            cli.post(
                f"/api/v1/challenges/{ch_id}/files",
                files={"file": ("h4.bin", b"h4_trunc_test\n", "text/plain")},
                headers={"X-CSRF-Token": csrf},
            ).json()["id"]
        )
    )

    with app.state.session_factory() as db:
        from app.db.models import Challenge

        ch_row = db.get(Challenge, ch_id)
        assert ch_row is not None
        owner_id = ch_row.created_by

        def _create_queued_job() -> uuid.UUID:
            j = Job(
                challenge_id=ch_id,
                file_id=file_id,
                created_by=owner_id,
                tool_id="strings",
                worker_profile="offline",
                status="queued",
                params_json={},
                equivalent_cli="strings ./target_artifact",
                stdout_preview="",
                stderr_preview="",
                is_truncated=False,
            )
            db.add(j)
            db.commit()
            return j.id

        j_out_id = _create_queued_job()
        j_err_id = _create_queued_job()

    bus = app.state.job_event_bus
    orig_subscribe = bus.subscribe
    sub_events: dict[str, threading.Event] = {
        str(j_out_id): threading.Event(),
        str(j_err_id): threading.Event(),
    }

    def _signal_subscribe(jid: str) -> object:
        q = orig_subscribe(jid)
        ev = sub_events.get(jid)
        if ev is not None:
            ev.set()
        return q

    monkeypatch.setattr(bus, "subscribe", _signal_subscribe)

    def _run_e2e_trunc_job(
        *,
        job_uuid: uuid.UUID,
        py_script: str,
        max_bytes: int,
    ) -> tuple[str, str]:
        started = threading.Event()

        def _fake_run_tool_job(**kwargs: object) -> ExecutionResult:
            started.set()
            assert sub_events[str(job_uuid)].wait(timeout=3.0), "SSE subscriber did not attach"
            res = execute_argv(
                [sys.executable, "-c", py_script],
                cwd=tmp_path,
                limits=ResourceLimits(
                    wall_timeout_seconds=5,
                    cpu_seconds=5,
                    memory_mb=512,
                    fsize_mb=8,
                    max_output_bytes=max_bytes,
                ),
                on_output_chunk=kwargs.get("on_output_chunk"),  # type: ignore[arg-type]
                cancel_check=kwargs.get("cancel_check"),  # type: ignore[arg-type]
            )
            return ExecutionResult(
                status=res.status,
                exit_code=res.exit_code,
                stdout=res.stdout,
                stderr=res.stderr,
                is_truncated=res.is_truncated,
                error_message=res.error_message,
                equivalent_cli="strings ./target_artifact",
                normalized_params={},
                stdout_truncated=res.stdout_truncated,
                stderr_truncated=res.stderr_truncated,
            )

        monkeypatch.setattr("app.jobs.backend.run_tool_job", _fake_run_tool_job)
        t = threading.Thread(
            target=execute_persisted_job,
            args=(job_uuid,),
            kwargs={
                "session_factory": app.state.session_factory,
                "settings": settings,
                "event_bus": bus,
                "cancel_flags": {},
            },
            daemon=True,
        )
        t.start()
        assert started.wait(timeout=3.0)
        live_resp = cli.get(f"/api/v1/jobs/{job_uuid}/stream")
        t.join(timeout=5.0)
        assert live_resp.status_code == 200
        replay_resp = cli.get(f"/api/v1/jobs/{job_uuid}/stream")
        assert replay_resp.status_code == 200
        return live_resp.text, replay_resp.text

    # Job 1: stdout has two complete lines (including flag + UTF-8 CRLF), then custom flag cut mid-token at byte 128
    out_script = (
        "import sys; "
        'line1 = "complete_1 " + "CTF{" + "full_stdout_111}\\n"; '
        'line2 = "complete_utf8_café\\r\\n"; '
        'line3 = "prefix_" + ("p" * 55) + "SEKRET_" + "DEAD" + "BEEF12345678" + ("q" * 40) + "\\n"; '
        "sys.stdout.buffer.write((line1 + line2 + line3).encode('utf-8'))"
    )
    live_1, replay_1 = _run_e2e_trunc_job(job_uuid=j_out_id, py_script=out_script, max_bytes=128)
    for sse_body in (live_1, replay_1):
        assert "complete_1 CTF{***REDACTED***}" in sse_body
        assert "complete_utf8_caf\\u00e9" in sse_body
        assert "output truncated at byte limit" in sse_body
        assert full_stdout_flag not in sse_body
        assert "full_stdout_111" not in sse_body
        assert custom_tok not in sse_body
        assert "SEKRET_DEAD" not in sse_body
        assert "DEADB" not in sse_body
        assert "prefix_ppp" not in sse_body

    # Job 2: clean stdout + stderr truncated mid-FLAG at byte 115
    err_script = (
        "import os, sys, time; "
        'os.write(1, b"stdout_clean_2\\n"); os.close(1); '
        "time.sleep(0.05); "
        'line1 = "stderr_ok\\n"; '
        'line2 = "err_p_" + ("e" * 70) + "FLAG{" + "stderr_secret_222}" + ("z" * 50) + "\\n"; '
        "sys.stderr.buffer.write((line1 + line2).encode('utf-8'))"
    )
    live_2, replay_2 = _run_e2e_trunc_job(job_uuid=j_err_id, py_script=err_script, max_bytes=115)
    for sse_body in (live_2, replay_2):
        assert "stdout_clean_2" in sse_body
        assert "stderr_ok" in sse_body
        assert "output truncated at byte limit" in sse_body
        assert stderr_tok not in sse_body
        assert "FLAG{stderr" not in sse_body
        assert "stderr_secret_222" not in sse_body
        assert "err_p_eee" not in sse_body

    # Inspect persisted DB previews, disk artifacts, and encrypted Flag rows
    with app.state.session_factory() as db:
        from app.core.crypto import VaultCipher

        j1 = db.get(Job, j_out_id)
        j2 = db.get(Job, j_err_id)
        assert j1 is not None and j2 is not None
        assert j1.is_truncated is True
        assert j2.is_truncated is True

        for txt in (j1.stdout_preview or "", j1.stderr_preview or "", j2.stdout_preview or "", j2.stderr_preview or ""):
            assert "full_stdout_111" not in txt
            assert "SEKRET_DEAD" not in txt
            assert "FLAG{stderr" not in txt
            assert "stderr_secret_222" not in txt
        assert "complete_1 CTF{***REDACTED***}" in (j1.stdout_preview or "")
        assert "complete_utf8_café\r\n" in (j1.stdout_preview or "")
        assert "output truncated at byte limit" in (j1.stdout_preview or "")
        assert "stdout_clean_2" in (j2.stdout_preview or "")
        assert "stderr_ok" in (j2.stderr_preview or "")
        assert "output truncated at byte limit" in (j2.stderr_preview or "")

        arts = db.scalars(select(JobArtifact).where(JobArtifact.job_id.in_([j_out_id, j_err_id]))).all()
        assert len(arts) >= 3
        for art in arts:
            blob_txt = resolve_blob_path(settings.storage_dir, art.storage_relpath).read_text(encoding="utf-8")
            assert "full_stdout_111" not in blob_txt
            assert "SEKRET_DEAD" not in blob_txt
            assert "FLAG{stderr" not in blob_txt
            assert "stderr_secret_222" not in blob_txt
            assert custom_tok not in blob_txt
            assert stderr_tok not in blob_txt

        # Complete pre-truncation flag is vaulted; no cut prefix registered as a flag
        flags = db.scalars(select(Flag).where(Flag.challenge_id == ch_id)).all()
        assert len(flags) == 1
        assert flags[0].value_masked == "CTF{***REDACTED***}"
        cipher = VaultCipher(settings.encryption_keys, settings.secret_key)
        assert flags[0].value_hmac == cipher.compute_hmac(full_stdout_flag)


def _mp_run_redaction_worker(text: str, custom_regex: str | None, repeats: int, err_q: object) -> None:
    try:
        from engines.flags import redact_flags_in_text

        for _ in range(repeats):
            out = redact_flags_in_text(text, custom_regex=custom_regex)
            assert out is not None
    except BaseException as exc:  # pragma: no cover - surfaced via queue
        err_q.put(repr(exc))  # type: ignore[attr-defined]


def _run_redaction_isolated(
    text: str,
    custom_regex: str | None = None,
    *,
    repeats: int = 1,
    timeout_seconds: float = 3.0,
) -> None:
    ctx = multiprocessing.get_context("forkserver")
    err_q = ctx.Queue()
    proc = _start_isolated(ctx, _mp_run_redaction_worker, (text, custom_regex, repeats, err_q))
    proc.join(timeout=timeout_seconds)
    if proc.is_alive():
        proc.terminate()
        proc.join(timeout=1.0)
        pytest.fail(f"Redaction timed out after {timeout_seconds}s in isolated process")
    assert proc.exitcode == 0, f"Isolated redaction worker exited with {proc.exitcode}"
    if not err_q.empty():
        pytest.fail(f"Isolated redaction worker raised: {err_q.get_nowait()}")


def test_h4_new_01_regex_perf_bypasses_redaction_bounds_and_registry_lifecycle(
    app: object,
    admin_client: tuple[TestClient, str],
    member_client: tuple[TestClient, str],
) -> None:
    """H4-NEW-01: Reject {1}/alternation/(?i:)/tail bypasses, bound redaction input, and manage global registry."""
    import re
    import uuid

    from fastapi import FastAPI

    from app.core.logging import (
        clear_custom_flag_regexes,
        get_registered_custom_flag_pattern_count,
        register_custom_flag_regex,
    )
    from engines.flags import redact_flags_in_text

    assert isinstance(app, FastAPI)
    cli, csrf = member_client
    admin_cli, admin_csrf = admin_client

    rejected_patterns = (
        # Repeated or unbarriered {1} bypasses
        "a" + "a{1}" * 62 + "!",
        "a" + "a{1}" + ("a" * 245) + "!",
        r"CTF\{" + r"a{1}" * 10 + r"\}",
        r"aa{1}!",
        r"a{1}[a-z]+",
        # Alternations with too many branches or excessive cumulative branch cost
        "(?:" + "|".join(f"a{i:02d}" for i in range(60)) + ")!",
        "(?:" + "|".join(f"p{i}" for i in range(13)) + r")\{[a-z]+\}",
        "(?:" + "|".join(("a" * 31 + str(i)) for i in range(6)) + "|b" + ("a" * 31) + ")!",
        # Inline (?i:...) case-insensitive bypasses
        "(?i:" + ("a" * 248) + ")!",
        "(?i:" + ("ab" * 124) + ")!",
        "(?i:a)" + ("a" * 248) + "!",
        "(?i:" + ("ab" * 17) + ")!",
        "(?i:a)" + ("a" * 25) + "!",
        # Non-literal / char-class prefixes with long literal tails
        "(?:a|b)" + ("a" * 240) + "!",
        r"a\w" + ("a" * 250) + "!",
        "a[a-z]" + ("a" * 240) + "!",
        "a" + ("[a-z]" * 8) + ("a" * 200) + "!",
        "a" + ("b" * 70) + "!",
        # Non-ASCII or invalid named groups
        "CTF\\{(?P<\u03b1>a)\\}",
        r"CTF\{(?P<1>a)\}",
        r"CTF\{(?P<>a)\}",
    )
    for bad in rejected_patterns:
        assert compile_safe_flag_regex(bad) is None, f"Should have rejected: {bad}"
        with pytest.raises((ValueError, re.error)):
            validate_safe_flag_regex(bad)

    # Accepted legitimate + boundary-level patterns must scan 2.5 MB rapidly in isolated processes
    adv_cases = [
        (r"(?i:CTF)\{[a-f0-9]{4,64}\}", ("CTF{" + ("a" * 63)) * 37_000),
        (
            r"(?:CTF|FLAG|HTB|THM|picoCTF|21F|DUCTF|CSAW|UIUCTF)\{[a-f0-9]+\}",
            ("CTF{" + ("a" * 60)) * 39_000,
        ),
        (r"CTF\{[a-z]{251}\}", ("CTF{" + ("a" * 250)) * 9_800),
        ("(?i:" + ("ab" * 16) + ")" + ("ab" * 15) + "!", ("ab" * 1_250_000)),
        ("(?:ab|cd)" + ("ab" * 29) + "!", ("ab" * 1_250_000)),
    ]
    for pat, adv_text in adv_cases:
        rx = validate_safe_flag_regex(pat)
        assert rx is not None
        _run_regex_isolated(pat, adv_text[:2_500_000], timeout_seconds=2.0)

    # redact_flags_in_text bounds >2.5M chars fail-closed and runs fast across repeated max-size calls
    custom_pat = r"SEKRET_[0-9A-F]{16}"
    early_flag = "CTF{" + "early_red_ok}"
    boundary_flag = "CTF{" + ("B" * 40) + "_boundary_cut_secret}"
    beyond_flag = "SEKRET_" + "DEAD" + "BEEF00112233"
    huge_text = (
        early_flag
        + "\n"
        + ("X" * (2_500_000 - len(early_flag) - 20))
        + boundary_flag
        + ("Y" * 100_000)
        + beyond_flag
    )
    redacted_huge = redact_flags_in_text(huge_text, custom_regex=custom_pat)
    assert "CTF{***REDACTED***}" in redacted_huge
    assert "2500000-char redaction safety limit" in redacted_huge
    assert "early_red_ok" not in redacted_huge
    assert "boundary_cut_secret" not in redacted_huge
    assert "CTF{" + ("B" * 10) not in redacted_huge
    assert beyond_flag not in redacted_huge

    max_payload = ("noise CTF{" + ("a" * 40) + "} ") * 45_000
    _run_redaction_isolated(max_payload[:2_500_000], custom_regex="(?:ab|cd)" + ("ab" * 29) + "!", repeats=5, timeout_seconds=3.0)

    # Global custom regex registry: capped at 32, deduplicated, updated in-place per challenge, cleaned on archive
    clear_custom_flag_regexes()
    try:
        ch_resp = cli.post(
            "/api/v1/challenges",
            json={"title": "RegLifecycle", "category": "misc", "flag_format_regex": r"P00_[0-9A-F]{16}"},
            headers={"X-CSRF-Token": csrf},
        )
        assert ch_resp.status_code == 201
        ch_id = str(ch_resp.json()["id"])
        assert get_registered_custom_flag_pattern_count() == 1

        # Updating the same challenge 45 times must evict its stale pattern (count remains 1)
        for idx in range(1, 46):
            p = f"UPD{idx:02d}_[0-9A-F]{{16}}"
            up_r = cli.patch(
                f"/api/v1/challenges/{ch_id}",
                json={"flag_format_regex": p},
                headers={"X-CSRF-Token": csrf},
            )
            assert up_r.status_code == 200
            assert get_registered_custom_flag_pattern_count() == 1

        # Archiving clears its unshared pattern completely
        arch_r = cli.post(
            f"/api/v1/challenges/{ch_id}/archive",
            headers={"X-CSRF-Token": csrf},
        )
        assert arch_r.status_code == 200
        assert get_registered_custom_flag_pattern_count() == 0

        # Shared pattern stays active while another unarchived challenge still references it
        shared_pat = r"SHAR_[0-9A-F]{16}"
        s1 = cli.post(
            "/api/v1/challenges",
            json={"title": "Shared1", "category": "misc", "flag_format_regex": shared_pat},
            headers={"X-CSRF-Token": csrf},
        ).json()["id"]
        s2 = cli.post(
            "/api/v1/challenges",
            json={"title": "Shared2", "category": "misc", "flag_format_regex": shared_pat},
            headers={"X-CSRF-Token": csrf},
        ).json()["id"]
        assert get_registered_custom_flag_pattern_count() == 1
        assert (
            cli.post(f"/api/v1/challenges/{s1}/archive", headers={"X-CSRF-Token": csrf}).status_code
            == 200
        )
        assert get_registered_custom_flag_pattern_count() == 1
        assert (
            cli.post(f"/api/v1/challenges/{s2}/archive", headers={"X-CSRF-Token": csrf}).status_code
            == 200
        )
        assert get_registered_custom_flag_pattern_count() == 0

        # Active challenge patterns are NEVER silently evicted across challenges/users (>32 active allowed up to 64).
        from app.core.logging import (
            MAX_ACTIVE_CUSTOM_FLAG_PATTERNS,
            get_registered_challenge_pattern_map_size,
        )

        for i in range(45):
            r = admin_cli.post(
                "/api/v1/challenges",
                json={"title": f"Cap{i}", "category": "misc", "flag_format_regex": f"CAP{i:02d}_[0-9A-F]{{16}}"},
                headers={"X-CSRF-Token": admin_csrf},
            )
            assert r.status_code == 201
            assert get_registered_custom_flag_pattern_count() == i + 1
            assert get_registered_challenge_pattern_map_size() == i + 1
        assert get_registered_custom_flag_pattern_count() <= MAX_ACTIVE_CUSTOM_FLAG_PATTERNS
    finally:
        clear_custom_flag_regexes()


def test_h4_new_02_analyzer_truncation_boundaries_and_persisted_results(
    app: object,
    member_client: tuple[TestClient, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """H4-NEW-02: Redact before slicing across Pillow, ASCII/UTF-16 strings, 2 MB boundary, ExifTool, and Binwalk."""
    import json

    from fastapi import FastAPI
    from PIL import PngImagePlugin

    from app.core.crypto import VaultCipher
    from app.db.models import AnalysisRun
    from engines.file_analyzer.analyzer import extract_strings_and_iocs
    from runner.executor import ExecutionResult

    assert isinstance(app, FastAPI)
    cli, csrf = member_client
    settings = app.state.settings

    custom_regex = r"SEKRET_[0-9A-F]{16}"
    ch_id = uuid.UUID(
        str(
            cli.post(
                "/api/v1/challenges",
                json={"title": "H4AnalyzerPersist", "category": "forensics", "flag_format_regex": custom_regex},
                headers={"X-CSRF-Token": csrf},
            ).json()["id"]
        )
    )

    def _upload_and_verify_persisted(
        filename: str,
        payload_bytes: bytes,
        mime: str,
        expected_flags: list[str],
        forbidden_fragments: list[str],
    ) -> dict[str, object]:
        up = cli.post(
            f"/api/v1/challenges/{ch_id}/files",
            files={"file": (filename, payload_bytes, mime)},
            headers={"X-CSRF-Token": csrf},
        )
        assert up.status_code == 201, up.text
        file_id = uuid.UUID(str(up.json()["id"]))

        api_res = cli.get(f"/api/v1/challenges/{ch_id}/files/{file_id}/analysis")
        assert api_res.status_code == 200
        api_json_str = json.dumps(api_res.json())
        for frag in forbidden_fragments:
            assert frag not in api_json_str, f"Leaked '{frag}' in API analysis response for {filename}"

        with app.state.session_factory() as db:
            run = db.scalar(select(AnalysisRun).where(AnalysisRun.file_id == file_id))
            assert run is not None
            rows = db.scalars(select(AnalysisResult).where(AnalysisResult.run_id == run.id)).all()
            assert rows
            persisted_dump = json.dumps(
                {"summary": run.summary_json, "sections": [r.payload_json for r in rows]}
            )
            for frag in forbidden_fragments:
                assert frag not in persisted_dump, f"Leaked '{frag}' in persisted AnalysisResult for {filename}"

            cipher = VaultCipher(settings.encryption_keys, settings.secret_key)
            stored_hmacs = {
                f.value_hmac
                for f in db.scalars(select(Flag).where(Flag.challenge_id == ch_id)).all()
            }
            for ef in expected_flags:
                assert cipher.compute_hmac(ef) in stored_hmacs, f"Missing vaulted flag for {filename}"

        return api_res.json()

    # 1) Pillow PNG metadata exceeding 300 chars and >65KB with flags straddling slice limits
    f_png_300 = "CTF{" + "pillow_300_cut_secret}"
    f_png_custom = "SEKRET_" + "FACE" + "CAFE12345678"
    f_png_65k = "CTF{" + "pillow_65k_cut_secret}"
    img_buf = io.BytesIO()
    img = Image.new("RGB", (4, 4), color=(10, 20, 30))
    meta = PngImagePlugin.PngInfo()
    meta.add_text("Comment", ("X" * 280) + f_png_300)
    meta.add_text("Author", ("P" * 280) + f_png_custom)
    meta.add_text("HugeTag", ("M" * 65_200) + f_png_65k)
    img.save(img_buf, format="PNG", pnginfo=meta)

    png_analysis = _upload_and_verify_persisted(
        "meta_300.png",
        img_buf.getvalue(),
        "image/png",
        expected_flags=[f_png_300, f_png_custom],
        forbidden_fragments=[
            "CTF{pillow",
            "pillow_300",
            "SEKRET_FACE",
            "FACECAFE",
            "pillow_65k",
            f_png_300,
            f_png_custom,
            f_png_65k,
        ],
    )
    meta_section = next(s["payload_json"] for s in png_analysis["results"] if s["section"] == "metadata")  # type: ignore[index]
    assert "CTF{***REDACTED***}" in meta_section["pillow"]["info"]["Comment"]

    # 2) Printable ASCII (>256 boundary) + start/end + UTF-16LE (>128 char boundary) + start/end
    f_asc_start = "CTF{" + "ascii_start_111}"
    f_asc_256 = "CTF{" + "split_across_256_boundary}"
    f_asc_end = "FLAG{" + "ascii_end_222}"
    f_u16_start = "CTF{" + "u16_start_333}"
    f_u16_256 = "CTF{" + "utf16_split_boundary}"
    f_u16_end = "SEKRET_" + "1234" + "5678ABCDEF00"

    strings_blob = (
        f_asc_start.encode("ascii")
        + b" trailing_noise\x00\x00"
        + (b"A" * 248)
        + f_asc_256.encode("ascii")
        + b"\x00\x00"
        + b"leading_noise_text_"
        + f_asc_end.encode("ascii")
        + b"\x00\x00\x00\x00"
        + (f_u16_start + "_u16_tail").encode("utf-16-le")
        + b"\x00\x00\x00\x00"
        + (("B" * 120) + f_u16_256).encode("utf-16-le")
        + b"\x00\x00\x00\x00"
        + ("u16_head_" + f_u16_end).encode("utf-16-le")
        + b"\x00\x00"
    )
    _upload_and_verify_persisted(
        "strings_boundaries.bin",
        strings_blob,
        "application/octet-stream",
        expected_flags=[f_asc_start, f_asc_256, f_asc_end, f_u16_start, f_u16_256, f_u16_end],
        forbidden_fragments=[
            "ascii_start_111",
            "CTF{split",
            "split_across_256",
            "256_boundary}",
            "ascii_end_222",
            "u16_start_333",
            "CTF{utf16",
            "utf16_split_boundary",
            "12345678ABCDEF00",
            "SEKRET_1234",
        ],
    )

    # 3) Flags crossing the 2 MB binary sample boundary (ASCII + UTF-16LE) and huge uninterrupted run fail-closed
    f_2mb_asc = "CTF{" + "2mb_ascii_boundary_ok}"
    blob_2mb_asc = (b"\x00" * (2_000_000 - 12)) + f_2mb_asc.encode("ascii") + b"\x00\x00tail"
    _upload_and_verify_persisted(
        "two_mb_ascii.bin",
        blob_2mb_asc,
        "application/octet-stream",
        expected_flags=[f_2mb_asc],
        forbidden_fragments=["CTF{2mb_ascii", "2mb_ascii_boundary_ok", f_2mb_asc],
    )

    f_2mb_u16 = "CTF{" + "2mb_u16_boundary_ok}"
    blob_2mb_u16 = (b"\x00" * (2_000_000 - 10)) + f_2mb_u16.encode("utf-16-le") + b"\x00\x00tail"
    _upload_and_verify_persisted(
        "two_mb_u16.bin",
        blob_2mb_u16,
        "application/octet-stream",
        expected_flags=[f_2mb_u16],
        forbidden_fragments=["CTF{2mb_u16", "2mb_u16_boundary_ok", f_2mb_u16],
    )

    # Huge uninterrupted printable run cut past 2 MB + overlap trims cut tail cleanly (fail closed)
    f_2mb_cut = "CTF{" + "2mb_cut_uninterrupted_secret}"
    huge_cut_blob = (b"Z" * 2_000_800) + f_2mb_cut.encode("ascii") + (b"Z" * 5_000)
    _upload_and_verify_persisted(
        "two_mb_uninterrupted_cut.bin",
        huge_cut_blob,
        "application/octet-stream",
        expected_flags=[],
        forbidden_fragments=["CTF{2mb_cut", "uninterrupted_secret", f_2mb_cut],
    )
    direct_cut = extract_strings_and_iocs(huge_cut_blob)
    assert all("2mb_cut" not in e["value"] and "CTF{" not in e["value"] for e in direct_cut["entries"])

    # 4) Binwalk >8000 chars and ExifTool JSON with flags before/at truncation boundaries
    f_bw_8000 = "CTF{" + "binwalk_8000_boundary_secret}"
    f_exif_300 = "CTF{" + "exif_json_key_val_secret}"

    def _mock_analyzer_tool_job(*, tool_id: str, **kwargs: object) -> ExecutionResult:
        if tool_id == "binwalk":
            return ExecutionResult(
                status="succeeded",
                exit_code=0,
                stdout=("B" * 7975) + f_bw_8000 + ("Q" * 1000) + "\n",
                stderr="",
                is_truncated=False,
            )
        if tool_id == "exiftool":
            return ExecutionResult(
                status="succeeded",
                exit_code=0,
                stdout=json.dumps([{"Author": ("E" * 350) + f_exif_300, f_exif_300: "key_val"}]),
                stderr="",
                is_truncated=False,
            )
        return ExecutionResult(status="failed", exit_code=1, stdout="", stderr="", is_truncated=False)

    monkeypatch.setattr("engines.file_analyzer.analyzer.run_tool_job", _mock_analyzer_tool_job)
    bw_analysis = _upload_and_verify_persisted(
        "binwalk_exif.bin",
        b"clean_dummy_payload",
        "application/octet-stream",
        expected_flags=[f_bw_8000, f_exif_300],
        forbidden_fragments=[
            "CTF{binwalk",
            "binwalk_8000_boundary_secret",
            "CTF{exif",
            "exif_json_key_val_secret",
            f_bw_8000,
            f_exif_300,
        ],
    )
    bw_meta = next(s["payload_json"] for s in bw_analysis["results"] if s["section"] == "metadata")  # type: ignore[index]
    assert "CTF{***REDACTED***}" in bw_meta["binwalk_summary"]


def test_h4_new_03_timeout_cancel_exception_fail_closed_and_normal_eof(
    app: object,
    member_client: tuple[TestClient, str],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """H4-NEW-03: Timeout, cancellation, and exception fail closed on incomplete lines while normal EOF preserves complete lines."""
    import sys
    import threading
    import time

    from fastapi import FastAPI

    from app.core.crypto import VaultCipher
    from app.db.models import Challenge, Job
    from app.jobs.backend import execute_persisted_job
    from app.uploads.storage import resolve_blob_path
    from runner.executor import ExecutionResult, INCOMPLETE_TERMINATION_NOTICE

    assert isinstance(app, FastAPI)
    cli, csrf = member_client
    settings = app.state.settings

    ch_id = uuid.UUID(
        str(
            cli.post(
                "/api/v1/challenges",
                json={"title": "H4FailClosedTerm", "category": "misc"},
                headers={"X-CSRF-Token": csrf},
            ).json()["id"]
        )
    )
    file_id = uuid.UUID(
        str(
            cli.post(
                f"/api/v1/challenges/{ch_id}/files",
                files={"file": ("term.bin", b"term_test\n", "text/plain")},
                headers={"X-CSRF-Token": csrf},
            ).json()["id"]
        )
    )

    with app.state.session_factory() as db:
        ch_row = db.get(Challenge, ch_id)
        assert ch_row is not None
        owner_id = ch_row.created_by

        def _make_job() -> uuid.UUID:
            j = Job(
                challenge_id=ch_id,
                file_id=file_id,
                created_by=owner_id,
                tool_id="strings",
                worker_profile="offline",
                status="queued",
                params_json={},
                equivalent_cli="strings ./target_artifact",
                stdout_preview="",
                stderr_preview="",
                is_truncated=False,
            )
            db.add(j)
            db.commit()
            return j.id

        j_to_out = _make_job()
        j_to_err = _make_job()
        j_cancel = _make_job()
        j_eof_flag = _make_job()
        j_exc = _make_job()

    bus = app.state.job_event_bus
    orig_subscribe = bus.subscribe
    sub_events: dict[str, threading.Event] = {
        str(jid): threading.Event() for jid in (j_to_out, j_to_err, j_cancel, j_eof_flag, j_exc)
    }

    def _signal_sub(jid: str) -> object:
        q = orig_subscribe(jid)
        ev = sub_events.get(jid)
        if ev is not None:
            ev.set()
        return q

    monkeypatch.setattr(bus, "subscribe", _signal_sub)

    def _run_real_job_with_sse(
        *,
        job_uuid: uuid.UUID,
        py_script: str,
        wall_timeout: int = 5,
        cancel_after_s: float | None = None,
    ) -> tuple[str, str]:
        started = threading.Event()
        cancel_event = threading.Event()
        cancel_flags: dict[str, threading.Event] = {str(job_uuid): cancel_event}
        cancel_lock = threading.Lock()
        seen_streams: set[str] = set()
        cancel_deadline: list[float] = [0.0]
        fallback_deadline: list[float] = [0.0]
        cancel_triggered: list[bool] = [False]

        def _trigger_cancel() -> bool:
            with cancel_lock:
                dl = cancel_deadline[0]
                fb = fallback_deadline[0]
                now = time.monotonic()
                if (dl > 0.0 and now >= dl) or (fb > 0.0 and now >= fb):
                    cancel_triggered[0] = True
                    cancel_event.set()
                    return True
            return cancel_event.is_set()

        cancel_fn = _trigger_cancel if cancel_after_s is not None else cancel_event.is_set

        def _fake_run(**kwargs: object) -> ExecutionResult:
            started.set()
            assert sub_events[str(job_uuid)].wait(timeout=3.0), "SSE subscriber did not attach"
            if cancel_after_s is not None:
                with cancel_lock:
                    fallback_deadline[0] = time.monotonic() + max(2.5, cancel_after_s)
            orig_on_chunk = kwargs.get("on_output_chunk")

            def _wrapped_on_chunk(stream_name: str, chunk: str) -> None:
                if callable(orig_on_chunk):
                    orig_on_chunk(stream_name, chunk)
                if cancel_after_s is not None:
                    with cancel_lock:
                        seen_streams.add(stream_name)
                        if {"stdout", "stderr"}.issubset(seen_streams) and cancel_deadline[0] == 0.0:
                            # Wait briefly after both initial lines arrive before triggering SIGKILL cancellation.
                            cancel_deadline[0] = time.monotonic() + 0.05

            res = execute_argv(
                [sys.executable, "-c", py_script],
                cwd=tmp_path,
                limits=ResourceLimits(
                    wall_timeout_seconds=wall_timeout,
                    cpu_seconds=5,
                    memory_mb=512,
                    fsize_mb=8,
                    max_output_bytes=262_144,
                ),
                on_output_chunk=_wrapped_on_chunk,  # type: ignore[arg-type]
                cancel_check=cancel_fn,
            )
            return ExecutionResult(
                status=res.status,
                exit_code=res.exit_code,
                stdout=res.stdout,
                stderr=res.stderr,
                is_truncated=res.is_truncated,
                error_message=res.error_message,
                equivalent_cli="strings ./target_artifact",
                normalized_params={},
                stdout_truncated=res.stdout_truncated,
                stderr_truncated=res.stderr_truncated,
            )

        monkeypatch.setattr("app.jobs.backend.run_tool_job", _fake_run)
        t = threading.Thread(
            target=execute_persisted_job,
            args=(job_uuid,),
            kwargs={
                "session_factory": app.state.session_factory,
                "settings": settings,
                "event_bus": bus,
                "cancel_flags": cancel_flags,
            },
            daemon=True,
        )
        t.start()
        assert started.wait(timeout=3.0)
        live = cli.get(f"/api/v1/jobs/{job_uuid}/stream")
        t.join(timeout=6.0)
        assert not t.is_alive(), "Job execution worker thread did not terminate"
        if cancel_after_s is not None:
            with cancel_lock:
                observed_cancel_deadline = cancel_deadline[0]
            assert observed_cancel_deadline > 0.0, (
                "Stream-arrival barrier did not arm cancel_deadline before cancellation"
            )
            assert cancel_triggered[0], "Cancellation callback did not trigger"
            assert cancel_event.is_set(), "Cancellation flag was not set"
        assert live.status_code == 200
        replay = cli.get(f"/api/v1/jobs/{job_uuid}/stream")
        assert replay.status_code == 200
        return live.text, replay.text

    # 1) SIGKILL timeout mid-flag on stdout after complete line
    f_to_complete = "CTF{" + "timeout_complete_111}"
    f_to_partial = "CTF{" + "timeout_cut_secret_222"
    live_to_out, rep_to_out = _run_real_job_with_sse(
        job_uuid=j_to_out,
        py_script=(
            "import os, time; "
            f'os.write(1, b"ok_before_to {f_to_complete}\\n{f_to_partial}"); '
            "time.sleep(5)"
        ),
        wall_timeout=1,
    )
    for body in (live_to_out, rep_to_out):
        assert "ok_before_to CTF{***REDACTED***}" in body
        assert "incomplete trailing line withheld" in body
        assert "timeout_complete_111" not in body
        assert "timeout_cut_secret_222" not in body
        assert f_to_partial not in body

    # 2) SIGKILL timeout mid-flag on stderr independently while stdout completed cleanly
    f_err_partial = "FLAG{" + "stderr_to_cut_333"
    live_to_err, rep_to_err = _run_real_job_with_sse(
        job_uuid=j_to_err,
        py_script=(
            "import os, time; "
            'os.write(1, b"stdout_ok_line\\n"); os.close(1); '
            f'os.write(2, b"stderr_hdr\\n{f_err_partial}"); '
            "time.sleep(5)"
        ),
        wall_timeout=1,
    )
    for body in (live_to_err, rep_to_err):
        assert "stdout_ok_line" in body
        assert "stderr_hdr" in body
        assert "incomplete trailing line withheld" in body
        assert "stderr_to_cut_333" not in body
        assert "FLAG{stderr_to" not in body

    # 3) Real cancellation mid-flag on both stdout and stderr
    f_can_complete = "CTF{" + "cancel_complete_444}"
    f_can_partial = "CTF{" + "cancel_cut_secret_555"
    live_can, rep_can = _run_real_job_with_sse(
        job_uuid=j_cancel,
        py_script=(
            "import os, time; "
            f'os.write(1, b"pre_cancel {f_can_complete}\\n{f_can_partial}"); '
            f'os.write(2, b"err_pre\\nFLAG{{cancel_err_secret_556"); '
            "time.sleep(5)"
        ),
        wall_timeout=5,
        cancel_after_s=0.25,
    )
    for body in (live_can, rep_can):
        assert '"status":"cancelled"' in body.replace(" ", "")
        assert "pre_cancel CTF{***REDACTED***}" in body
        assert "err_pre" in body
        assert "incomplete trailing line withheld" in body
        assert "cancel_complete_444" not in body
        assert "cancel_cut_secret_555" not in body
        assert f_can_partial not in body
        assert "cancel_err_secret_556" not in body

    # 4) Normal EOF with no trailing newline preserves benign text cleanly (direct executor check)
    r_benign_eof = execute_argv(
        [sys.executable, "-c", 'import os; os.write(1, b"normal_eof_no_newline_ok")'],
        cwd=tmp_path,
        limits=ResourceLimits(wall_timeout_seconds=5, cpu_seconds=5, memory_mb=512, fsize_mb=8, max_output_bytes=262_144),
    )
    assert r_benign_eof.status == "succeeded"
    assert r_benign_eof.stdout == "normal_eof_no_newline_ok"
    assert INCOMPLETE_TERMINATION_NOTICE not in r_benign_eof.stdout

    # 5) Normal EOF with complete final flag line without trailing newline is redacted & vaulted
    f_eof_complete = "CTF{" + "eof_complete_no_nl_666}"
    live_eof, rep_eof = _run_real_job_with_sse(
        job_uuid=j_eof_flag,
        py_script=f'import os; os.write(1, b"final_line {f_eof_complete}")',
        wall_timeout=5,
    )
    for body in (live_eof, rep_eof):
        assert "final_line CTF{***REDACTED***}" in body
        assert "eof_complete_no_nl_666" not in body
        assert "incomplete trailing line withheld" not in body

    # 6) Mid-stream exception keeps complete redacted line and withholds incomplete trailing line
    f_exc_complete = "CTF{" + "exc_complete_777}"
    f_exc_partial = "CTF{" + "exc_partial_secret_888"

    def _run_exc_job(**kwargs: object) -> ExecutionResult:
        cb = kwargs["on_output_chunk"]
        assert callable(cb)
        assert sub_events[str(j_exc)].wait(timeout=3.0)
        cb("stdout", f"before_exc {f_exc_complete}\n{f_exc_partial}")
        raise RuntimeError(f"crashed holding {f_exc_partial}")

    monkeypatch.setattr("app.jobs.backend.run_tool_job", _run_exc_job)
    t_exc = threading.Thread(
        target=execute_persisted_job,
        args=(j_exc,),
        kwargs={
            "session_factory": app.state.session_factory,
            "settings": settings,
            "event_bus": bus,
            "cancel_flags": {},
        },
        daemon=True,
    )
    t_exc.start()
    live_exc_resp = cli.get(f"/api/v1/jobs/{j_exc}/stream")
    t_exc.join(timeout=5.0)
    assert not t_exc.is_alive(), "Exception job worker thread did not terminate"
    assert live_exc_resp.status_code == 200
    assert "before_exc CTF{***REDACTED***}" in live_exc_resp.text
    assert "incomplete trailing line withheld" in live_exc_resp.text
    assert "exc_complete_777" not in live_exc_resp.text
    assert "exc_partial_secret_888" not in live_exc_resp.text

    # Verify DB previews, disk artifacts, and encrypted Flag rows across all persisted jobs
    forbidden_all = (
        "timeout_complete_111",
        "timeout_cut_secret_222",
        f_to_partial,
        "stderr_to_cut_333",
        "cancel_complete_444",
        "cancel_cut_secret_555",
        f_can_partial,
        "cancel_err_secret_556",
        "eof_complete_no_nl_666",
        "exc_complete_777",
        "exc_partial_secret_888",
    )
    expected_statuses = {
        j_to_out: "timed_out",
        j_to_err: "timed_out",
        j_cancel: "cancelled",
        j_eof_flag: "succeeded",
        j_exc: "rejected",
    }
    with app.state.session_factory() as db:
        for jid in (j_to_out, j_to_err, j_cancel, j_eof_flag, j_exc):
            row = db.get(Job, jid)
            assert row is not None
            assert row.status == expected_statuses[jid]
            if jid == j_cancel:
                assert row.exit_code == -9
                assert row.error_message == "Job cancelled by operator"
            for txt in (row.stdout_preview or "", row.stderr_preview or "", row.error_message or ""):
                for secret_s in forbidden_all:
                    assert secret_s not in txt
            for art in row.artifacts:
                blob_txt = resolve_blob_path(settings.storage_dir, art.storage_relpath).read_text(encoding="utf-8")
                for secret_s in forbidden_all:
                    assert secret_s not in blob_txt

        cipher = VaultCipher(settings.encryption_keys, settings.secret_key)
        flag_hmacs = {
            f.value_hmac
            for f in db.scalars(select(Flag).where(Flag.challenge_id == ch_id)).all()
        }
        assert len(flag_hmacs) == 3
        for complete_flag in (f_to_complete, f_can_complete, f_eof_complete):
            assert cipher.compute_hmac(complete_flag) in flag_hmacs


def test_h5_new_02_analyzer_no_per_string_regex_recompilation_and_benchmark(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """H5-NEW-02: Validate/compile custom regex once per analysis and avoid 400k-string CPU DoS."""
    import time

    import engines.file_analyzer.analyzer as fa_mod
    import engines.flags as flags_mod
    from engines.file_analyzer.analyzer import extract_strings_and_iocs

    payload_2mb = b"AAAA\x00" * 400_000
    assert len(payload_2mb) == 2_000_000

    compile_calls = 0
    orig_compile = flags_mod.compile_safe_flag_regex

    def _counting_compile(pattern: str | None):
        nonlocal compile_calls
        compile_calls += 1
        return orig_compile(pattern)

    monkeypatch.setattr(flags_mod, "compile_safe_flag_regex", _counting_compile)
    monkeypatch.setattr(fa_mod, "compile_safe_flag_regex", _counting_compile)

    complex_pat = "(?:ab|cd)" + ("ab" * 29) + "!"
    for rx in (None, r"SEKRET_[0-9A-F]{16}", complex_pat):
        compile_calls = 0
        t0 = time.perf_counter()
        res = extract_strings_and_iocs(payload_2mb, flag_regex=rx)
        elapsed = time.perf_counter() - t0
        assert res["total_extracted"] == 400_000
        assert compile_calls <= 1, f"Expected <=1 compile per 400k analysis, got {compile_calls}"
        assert elapsed < 3.0, f"2MB 400k-string analysis took too long ({elapsed:.3f}s) for {rx!r}"

    # Verify redaction still covers strings, URLs, hex/Base64 candidates, and entries
    f_url = "SEKRET_" + "AABBCCDD" + "11223344"
    f_entry = "CTF{" + "perf_entry_secret}"
    f_hex = "CTF{" + "DEADBEEFCAFE001122}"
    mixed = (
        f"entry_{f_entry}_tail\x00\x00"
        f"https://example.test/{f_url}\x00\x00"
        f"{f_hex}\x00\x00"
        + (b"BBBB\x00" * 1000).decode("ascii")
    ).encode("ascii")
    out = extract_strings_and_iocs(mixed, flag_regex=r"SEKRET_[0-9A-F]{16}")
    dumped = str(out["entries"]) + str(out["iocs"]["urls"]) + str(out["iocs"]["hex_candidates"]) + str(out["iocs"]["base64_candidates"])
    for leaked in ("AABBCCDD", "perf_entry_secret", "DEADBEEFCAFE001122"):
        assert leaked not in dumped
    assert "CTF{***REDACTED***}" in out["entries"][0]["value"]
    assert "https://example.test/***REDACTED***" in out["iocs"]["urls"]


def test_h5_new_01_and_h5_new_03_fail_closed_truncation_boundaries(
    app: object,
    member_client: tuple[TestClient, str],
) -> None:
    """H5-NEW-01 & H5-NEW-03: Never slice before redacting; fail closed on cut boundaries across logs & analyzer."""
    import json
    import logging

    from fastapi import FastAPI
    from PIL import PngImagePlugin

    from app.core.crypto import VaultCipher
    from app.core.logging import (
        JsonFormatter,
        _LOG_TRUNCATED_NOTICE,
        _redact_string,
        clear_custom_flag_regexes,
        register_custom_flag_regex,
    )
    from app.db.models import AnalysisRun
    from engines.flags import redact_flags_in_text

    assert isinstance(app, FastAPI)
    cli, csrf = member_client
    settings = app.state.settings

    # 1) H5-NEW-01: redact_flags_in_text at 2_499_488 (old 512-char cut) & 2_500_000 (unbounded >512 flag)
    f_2499488 = "CTF{" + "split_2499488_secret_leaked}"
    txt_a = ("X" * (2_500_000 - 512 - 12)) + f_2499488 + ("Y" * 1000)
    red_a = redact_flags_in_text(txt_a)
    assert "CTF{split_24" not in red_a
    assert "split_2499488" not in red_a
    assert "2500000-char redaction safety limit" in red_a

    # Preserves earlier complete newline-terminated lines while failing closed on cut final line
    f_early = "CTF{" + "early_complete_ok}"
    txt_multi = f"{f_early}\nbenign_line_2\n" + ("P" * 2_499_950) + "CTF{" + ("q" * 100) + "}"
    red_multi = redact_flags_in_text(txt_multi)
    assert "CTF{***REDACTED***}\nbenign_line_2\n" in red_multi
    assert "early_complete_ok" not in red_multi
    assert "CTF{qqqq" not in red_multi

    # Unbounded custom regex > 512 chars crossing 2.5M limit fails closed
    long_unbounded = "SEKRET_{" + ("a" * 900) + "}"
    txt_unbounded = ("X" * (2_500_000 - 800)) + long_unbounded + ("Y" * 500)
    red_unb = redact_flags_in_text(txt_unbounded, custom_regex=r"SEKRET_\{[a-z]+\}")
    assert "SEKRET_{aaaa" not in red_unb

    # Logging _redact_string & JsonFormatter at 65_024 and 65_536
    clear_custom_flag_regexes()
    try:
        register_custom_flag_regex(r"SEKRET_\{[a-z]+\}", challenge_id=uuid.uuid4())
        f_log_cut = "CTF{" + "log_split_65024_secret}"
        log_single = ("L" * (65_536 - 512 - 14)) + f_log_cut + ("M" * 1000)
        red_log = _redact_string(log_single)
        assert "CTF{log_split" not in red_log
        assert _LOG_TRUNCATED_NOTICE in red_log

        rec = logging.LogRecord("ctfforge", logging.INFO, "audit.py", 1, log_single, (), None)
        fmt_out = JsonFormatter().format(rec)
        assert "CTF{log_split" not in fmt_out

        # Multi-line log keeps complete lines & drops cut long unbounded flag
        log_multi = f"ok_line {f_early}\n" + ("K" * 65_000) + "SEKRET_{" + ("z" * 900) + "}"
        red_log_m = _redact_string(log_multi)
        assert "ok_line [REDACTED]\n" in red_log_m
        assert "SEKRET_{zzzz" not in red_log_m
        assert "early_complete_ok" not in red_log_m
    finally:
        clear_custom_flag_regexes()

    # 2) H5-NEW-03: Full API + persisted AnalysisResult + Vault reproduction across all analyzer boundaries
    unbounded_rx = r"SEKRET_\{[a-z0-9_]+\}"
    ch_id = uuid.UUID(
        str(
            cli.post(
                "/api/v1/challenges",
                json={"title": "H5BoundaryAudit", "category": "forensics", "flag_format_regex": unbounded_rx},
                headers={"X-CSRF-Token": csrf},
            ).json()["id"]
        )
    )

    def _upload_and_check(
        filename: str,
        payload: bytes,
        mime: str,
        *,
        expected_flags: list[str],
        forbidden: list[str],
    ) -> dict[str, object]:
        up = cli.post(
            f"/api/v1/challenges/{ch_id}/files",
            files={"file": (filename, payload, mime)},
            headers={"X-CSRF-Token": csrf},
        )
        assert up.status_code == 201, up.text
        fid = uuid.UUID(str(up.json()["id"]))
        ar = cli.get(f"/api/v1/challenges/{ch_id}/files/{fid}/analysis")
        assert ar.status_code == 200
        api_dump = json.dumps(ar.json())
        for frag in forbidden:
            assert frag not in api_dump, f"API leaked {frag!r} in {filename}"

        with app.state.session_factory() as db:
            run = db.scalar(select(AnalysisRun).where(AnalysisRun.file_id == fid))
            assert run is not None
            rows = db.scalars(select(AnalysisResult).where(AnalysisResult.run_id == run.id)).all()
            db_dump = json.dumps({"summary": run.summary_json, "sections": [r.payload_json for r in rows]})
            for frag in forbidden:
                assert frag not in db_dump, f"DB leaked {frag!r} in {filename}"
            cipher = VaultCipher(settings.encryption_keys, settings.secret_key)
            vault_hmacs = {
                f.value_hmac for f in db.scalars(select(Flag).where(Flag.challenge_id == ch_id)).all()
            }
            for ef in expected_flags:
                assert cipher.compute_hmac(ef) in vault_hmacs, f"Missing vaulted flag for {filename}"
        return ar.json()

    # Old 2_000_512 ASCII & 2_001_024 UTF-16LE margin exploits + complete overlap crossing
    f_asc_margin = "CTF{" + "DEADBEEFCAFEBABE0123456789ABCDEF}"
    res_asc = _upload_and_check(
        "ascii_2mb_overlap_cut.bin",
        b"benign_before\x00" + (b"A" * (2_000_512 - 28 - 14)) + b" https://evil.test/" + f_asc_margin.encode("ascii") + (b"B" * 8000),
        "application/octet-stream",
        expected_flags=[],
        forbidden=["DEADBEEFCAFEBABE", "CTF{DEADBEEF", "evil.test"],
    )
    str_sec_a = next(r["payload_json"] for r in res_asc["results"] if r["section"] == "strings")  # type: ignore[index]
    assert any("benign_before" in e["value"] for e in str_sec_a["entries"])
    assert str_sec_a["scan_truncated"] is True

    f_u16_margin = "CTF{" + "FACEFEED112233445566778899AABBCC}"
    u16_blob = ("benign_u16\x00" + ("A" * (1_000_512 - 28)) + " https://u16.test/" + f_u16_margin + ("B" * 6000)).encode("utf-16-le")
    _upload_and_check(
        "utf16_2mb_overlap_cut.bin",
        u16_blob,
        "application/octet-stream",
        expected_flags=[],
        forbidden=["FACEFEED11223344", "CTF{FACEFEED", "u16.test"],
    )

    # Complete long >512 custom flag inside overlap vs cut long >512 custom flag at 2MB+4096
    f_long_complete = "SEKRET_{" + ("k" * 700) + "}"
    _upload_and_check(
        "long_custom_complete.bin",
        b"start_ok " + f_long_complete.encode("ascii") + b"\x00\x00" + (b"\x00" * (2_000_000 - 1500)) + ("mid_" + f_long_complete).encode("ascii") + b"\x00\x00" + b"trailing_benign",
        "application/octet-stream",
        expected_flags=[f_long_complete],
        forbidden=["k" * 30, "SEKRET_{kkk"],
    )

    f_long_cut = "SEKRET_{" + ("z" * 1200) + "_secret_end}"
    _upload_and_check(
        "long_custom_cut.bin",
        b"benign_before_cut\x00" + (b"\x00" * 2_003_800) + f_long_cut.encode("ascii") + (b"Z" * 3000),
        "application/octet-stream",
        expected_flags=[],
        forbidden=["SEKRET_{zzz", "z" * 40, "secret_end"],
    )

    # Flags at start/middle/end of small file + fixed custom flag crossing 2MB (complete inside 4096 overlap)
    f_start = "CTF{" + "pos_start_11}"
    f_mid = "SEKRET_{" + "pos_mid_22}"
    f_end = "FLAG{" + "pos_end_33}"
    _upload_and_check(
        "start_mid_end.bin",
        f"{f_start}\x00benign_gap\x00{f_mid}\x00{f_end}".encode("ascii"),
        "application/octet-stream",
        expected_flags=[f_start, f_mid, f_end],
        forbidden=["pos_start_11", "pos_mid_22", "pos_end_33"],
    )

    f_fixed_2mb = "SEKRET_{" + "cross_2mb_ok_99}"
    _upload_and_check(
        "custom_2mb_complete.bin",
        (b"\x00" * (2_000_000 - 8)) + f_fixed_2mb.encode("ascii") + b"\x00\x00end_ok",
        "application/octet-stream",
        expected_flags=[f_fixed_2mb],
        forbidden=["cross_2mb_ok_99", "SEKRET_{cross"],
    )

    # Pillow >65KB single-line fails closed & multi-line preserves complete lines safely
    f_pil_single = "CTF{" + "pillow_65k_single_cut_secret}"
    f_pil_line1 = "CTF{" + "pillow_multiline_ok}"
    img_buf = io.BytesIO()
    im = Image.new("RGB", (4, 4))
    meta = PngImagePlugin.PngInfo()
    meta.add_text("SingleHuge", ("P" * 65_014) + f_pil_single + ("Q" * 1000))
    meta.add_text("MultiHuge", f"{f_pil_line1}\n" + ("R" * 65_500) + "CTF{pillow_multi_tail_secret}")
    im.save(img_buf, format="PNG", pnginfo=meta)
    png_res = _upload_and_check(
        "pillow_65k_failclosed.png",
        img_buf.getvalue(),
        "image/png",
        expected_flags=[f_pil_line1],
        forbidden=["pillow_65k_single_cut", "pillow_multiline_ok", "pillow_multi_tail_secret"],
    )
    p_meta = next(r["payload_json"] for r in png_res["results"] if r["section"] == "metadata")  # type: ignore[index]
    assert "omitted" in p_meta["pillow"]["info"]["SingleHuge"]
    assert "CTF{***REDACTED***}" in p_meta["pillow"]["info"]["MultiHuge"]


def test_h5_new_04_signal_terminated_subprocesses_fail_closed(
    app: object,
    member_client: tuple[TestClient, str],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """H5-NEW-04: Signal-terminated subprocesses (RLIMIT_CPU, SIGKILL, SIGXFSZ, SIGABRT) fail closed on all surfaces."""
    import signal
    import sys
    import threading

    from fastapi import FastAPI

    from app.db.models import Challenge, Job
    from app.jobs.backend import execute_persisted_job
    from app.uploads.storage import resolve_blob_path
    from runner.executor import ExecutionResult, INCOMPLETE_TERMINATION_NOTICE

    assert isinstance(app, FastAPI)
    cli, csrf = member_client
    settings = app.state.settings

    ch_id = uuid.UUID(
        str(
            cli.post(
                "/api/v1/challenges",
                json={"title": "H5SignalFailClosed", "category": "misc"},
                headers={"X-CSRF-Token": csrf},
            ).json()["id"]
        )
    )
    fid = uuid.UUID(
        str(
            cli.post(
                f"/api/v1/challenges/{ch_id}/files",
                files={"file": ("sig.bin", b"signal\n", "text/plain")},
                headers={"X-CSRF-Token": csrf},
            ).json()["id"]
        )
    )

    with app.state.session_factory() as db:
        ch_row = db.get(Challenge, ch_id)
        assert ch_row is not None
        owner_id = ch_row.created_by

    def _run_e2e_signal_job(py_script: str, *, cpu_seconds: int = 2, fsize_mb: int = 8) -> tuple[str, str, uuid.UUID]:
        with app.state.session_factory() as db:
            j = Job(
                challenge_id=ch_id,
                file_id=fid,
                created_by=owner_id,
                tool_id="strings",
                worker_profile="offline",
                status="queued",
                params_json={},
                equivalent_cli="strings ./target_artifact",
                stdout_preview="",
                stderr_preview="",
                is_truncated=False,
            )
            db.add(j)
            db.commit()
            jid = j.id

        bus = app.state.job_event_bus
        orig_subscribe = bus.subscribe
        sub_ev = threading.Event()
        started = threading.Event()

        def _signal_sub(k: str) -> object:
            q = orig_subscribe(k)
            if k == str(jid):
                sub_ev.set()
            return q

        def _fake_run(**kwargs: object) -> ExecutionResult:
            started.set()
            assert sub_ev.wait(timeout=3.0)
            res = execute_argv(
                [sys.executable, "-c", py_script],
                cwd=tmp_path,
                limits=ResourceLimits(
                    wall_timeout_seconds=10,
                    cpu_seconds=cpu_seconds,
                    memory_mb=512,
                    fsize_mb=fsize_mb,
                    max_output_bytes=262_144,
                ),
                on_output_chunk=kwargs.get("on_output_chunk"),  # type: ignore[arg-type]
                cancel_check=kwargs.get("cancel_check"),  # type: ignore[arg-type]
            )
            return ExecutionResult(
                status=res.status,
                exit_code=res.exit_code,
                stdout=res.stdout,
                stderr=res.stderr,
                is_truncated=res.is_truncated,
                error_message=res.error_message,
                equivalent_cli="strings ./target_artifact",
                normalized_params={},
                stdout_truncated=res.stdout_truncated,
                stderr_truncated=res.stderr_truncated,
                terminated_by_signal=res.terminated_by_signal,
            )

        monkeypatch.setattr(bus, "subscribe", _signal_sub)
        monkeypatch.setattr("app.jobs.backend.run_tool_job", _fake_run)
        t = threading.Thread(
            target=execute_persisted_job,
            args=(jid,),
            kwargs={
                "session_factory": app.state.session_factory,
                "settings": settings,
                "event_bus": bus,
                "cancel_flags": {},
            },
            daemon=True,
        )
        t.start()
        assert started.wait(timeout=3.0)
        live = cli.get(f"/api/v1/jobs/{jid}/stream")
        t.join(timeout=8.0)
        assert live.status_code == 200
        replay = cli.get(f"/api/v1/jobs/{jid}/stream")
        assert replay.status_code == 200
        return live.text, replay.text, jid

    # 1) RLIMIT_CPU killing mid-flag on stdout & stderr simultaneously (e2e all surfaces)
    cpu_script = (
        "import os; "
        'os.write(1, b"cpu_ok_line\\nCTF{rlimit_cpu_partial_stdout"); '
        'os.write(2, b"cpu_err_ok\\nFLAG{rlimit_cpu_partial_stderr"); '
        "x = 0\nwhile True: x += 1"
    )
    direct_cpu = execute_argv(
        [sys.executable, "-c", cpu_script],
        cwd=tmp_path,
        limits=ResourceLimits(wall_timeout_seconds=10, cpu_seconds=1, memory_mb=512, fsize_mb=8, max_output_bytes=262_144),
    )
    assert direct_cpu.status == "failed"
    assert direct_cpu.exit_code is not None and direct_cpu.exit_code < 0
    assert direct_cpu.terminated_by_signal is True
    assert "cpu_ok_line\n" in direct_cpu.stdout
    assert INCOMPLETE_TERMINATION_NOTICE in direct_cpu.stdout
    assert "rlimit_cpu_partial_stdout" not in direct_cpu.stdout
    assert "rlimit_cpu_partial_stderr" not in direct_cpu.stderr

    live_cpu, rep_cpu, jid_cpu = _run_e2e_signal_job(cpu_script, cpu_seconds=1)
    for body in (live_cpu, rep_cpu):
        assert "cpu_ok_line" in body
        assert "cpu_err_ok" in body
        assert "incomplete trailing line withheld" in body
        assert "rlimit_cpu_partial_stdout" not in body
        assert "rlimit_cpu_partial_stderr" not in body
        assert "CTF{rlimit_cpu" not in body

    # 2) Independent stdout-only and stderr-only signal kills via SIGKILL + SIGABRT + RLIMIT_FSIZE
    sigkill_script = (
        "import os, signal; "
        'os.write(1, b"sigkill_ok\\nCTF{sigkill_cut_out"); '
        'os.write(2, b"sigkill_err_complete\\n"); '
        "os.kill(os.getpid(), signal.SIGKILL)"
    )
    live_sk, rep_sk, jid_sk = _run_e2e_signal_job(sigkill_script)
    for body in (live_sk, rep_sk):
        assert "sigkill_ok" in body
        assert "sigkill_err_complete" in body
        assert "sigkill_cut_out" not in body
        assert "CTF{sigkill_cut" not in body

    fsize_script = (
        "import os, signal; "
        "signal.signal(signal.SIGXFSZ, signal.SIG_DFL); "
        'os.write(2, b"fsize_err_ok\\nFLAG{fsize_cut_err"); '
        'open("big.tmp", "wb").write(b"A" * (2 * 1024 * 1024))'
    )
    live_fs, rep_fs, jid_fs = _run_e2e_signal_job(fsize_script, fsize_mb=1)
    for body in (live_fs, rep_fs):
        assert "fsize_err_ok" in body
        assert "fsize_cut_err" not in body
        assert "FLAG{fsize_cut" not in body

    # Verify DB previews, error_message, and disk artifacts fail closed for all signal-killed jobs
    with app.state.session_factory() as db:
        for jid in (jid_cpu, jid_sk, jid_fs):
            row = db.get(Job, jid)
            assert row is not None
            assert row.status == "failed"
            assert row.exit_code is not None and row.exit_code < 0
            for txt in (row.stdout_preview or "", row.stderr_preview or "", row.error_message or ""):
                for s in ("rlimit_cpu_partial", "sigkill_cut_out", "fsize_cut_err", "CTF{", "FLAG{"):
                    assert s not in txt
            for art in row.artifacts:
                blob_txt = resolve_blob_path(settings.storage_dir, art.storage_relpath).read_text(encoding="utf-8")
                for s in ("rlimit_cpu_partial", "sigkill_cut_out", "fsize_cut_err", "CTF{", "FLAG{"):
                    assert s not in blob_txt

    # Normal EOF without trailing newline remains preserved cleanly
    r_eof = execute_argv(
        [sys.executable, "-c", 'import os; os.write(1, b"benign_no_nl_signal_check")'],
        cwd=tmp_path,
        limits=ResourceLimits(wall_timeout_seconds=5, cpu_seconds=5, memory_mb=512, fsize_mb=8, max_output_bytes=262_144),
    )
    assert r_eof.status == "succeeded"
    assert r_eof.terminated_by_signal is False
    assert r_eof.stdout == "benign_no_nl_signal_check"


def test_h5_new_05_custom_regex_registry_lifecycle_capacity_and_startup(
    app: object,
    admin_client: tuple[TestClient, str],
    member_client: tuple[TestClient, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """H5-NEW-05: No silent eviction of active patterns, archived PATCH guard, no redundant compiles, startup sync."""
    import logging
    import threading

    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    import engines.flags as flags_mod
    from app.core.logging import (
        JsonFormatter,
        MAX_ACTIVE_CUSTOM_FLAG_PATTERNS,
        clear_custom_flag_regexes,
        get_registered_challenge_pattern_map_size,
        get_registered_custom_flag_pattern_count,
        register_custom_flag_regex,
        reconcile_custom_flag_regexes,
        unregister_custom_flag_regex,
    )
    from app.db.models import Challenge

    assert isinstance(app, FastAPI)
    cli_admin, csrf_admin = admin_client
    cli_member, csrf_member = member_client

    clear_custom_flag_regexes()
    try:
        # 1) User A creates challenge; User B creating 40 challenges must NEVER evict User A's active regex
        a_resp = cli_member.post(
            "/api/v1/challenges",
            json={"title": "MemberActive", "category": "misc", "flag_format_regex": r"ALICE_[0-9A-F]{16}"},
            headers={"X-CSRF-Token": csrf_member},
        )
        assert a_resp.status_code == 201
        alice_ch_id = uuid.UUID(str(a_resp.json()["id"]))

        for i in range(40):
            rb = cli_admin.post(
                "/api/v1/challenges",
                json={"title": f"AdminOther{i}", "category": "misc", "flag_format_regex": f"ADM{i:02d}_[0-9A-F]{{16}}"},
                headers={"X-CSRF-Token": csrf_admin},
            )
            assert rb.status_code == 201

        assert get_registered_custom_flag_pattern_count() == 41
        assert get_registered_challenge_pattern_map_size() == 41

        # Verify actual JsonFormatter redacts BOTH User A and all User B challenges
        fmt = JsonFormatter()
        alice_log = fmt.format(logging.LogRecord("ctfforge", logging.INFO, "t.py", 1, "secret ALICE_0011223344556677", (), None))
        b0_log = fmt.format(logging.LogRecord("ctfforge", logging.INFO, "t.py", 1, "secret ADM00_0011223344556677", (), None))
        assert "ALICE_0011223344556677" not in alice_log
        assert "ADM00_0011223344556677" not in b0_log

        # 2) Explicit capacity rejection above 64 active distinct patterns; reusing existing pattern succeeds
        for i in range(40, MAX_ACTIVE_CUSTOM_FLAG_PATTERNS - 1):
            rb = cli_admin.post(
                "/api/v1/challenges",
                json={"title": f"AdminOther{i}", "category": "misc", "flag_format_regex": f"ADM{i:02d}_[0-9A-F]{{16}}"},
                headers={"X-CSRF-Token": csrf_admin},
            )
            assert rb.status_code == 201
        assert get_registered_custom_flag_pattern_count() == MAX_ACTIVE_CUSTOM_FLAG_PATTERNS

        over_r = cli_admin.post(
            "/api/v1/challenges",
            json={"title": "OverCap", "category": "misc", "flag_format_regex": r"OVERCAP_[0-9A-F]{16}"},
            headers={"X-CSRF-Token": csrf_admin},
        )
        assert over_r.status_code == 400
        assert "capacity" in over_r.text.lower()

        reuse_r = cli_admin.post(
            "/api/v1/challenges",
            json={"title": "ReuseAtCap", "category": "misc", "flag_format_regex": r"ALICE_[0-9A-F]{16}"},
            headers={"X-CSRF-Token": csrf_admin},
        )
        assert reuse_r.status_code == 201

        # Archiving User A still keeps ALICE_ active while ReuseAtCap is active, then drops when ReuseAtCap archives
        assert cli_member.post(f"/api/v1/challenges/{alice_ch_id}/archive", headers={"X-CSRF-Token": csrf_member}).status_code == 200
        assert get_registered_custom_flag_pattern_count() == MAX_ACTIVE_CUSTOM_FLAG_PATTERNS

        # PATCH on already-archived challenge (without status field) MUST NOT re-register regex
        arch_patch = cli_member.patch(
            f"/api/v1/challenges/{alice_ch_id}",
            json={"flag_format_regex": r"ARCHPATCH_[0-9A-F]{16}"},
            headers={"X-CSRF-Token": csrf_member},
        )
        assert arch_patch.status_code == 200
        arch_log = fmt.format(logging.LogRecord("ctfforge", logging.INFO, "t.py", 1, "not_active ARCHPATCH_0011223344556677", (), None))
        assert "ARCHPATCH_0011223344556677" in arch_log

        # Deleting / rolling back DB session syncs cleanly
        reuse_id = uuid.UUID(str(reuse_r.json()["id"]))
        map_before_rollback = get_registered_challenge_pattern_map_size()
        with app.state.session_factory() as db:
            ch_tmp = Challenge(
                title="RolledBack",
                slug=f"rolled-back-{uuid.uuid4().hex[:8]}",
                category="misc",
                difficulty="easy",
                flag_format_regex=r"ROLLBACK_[0-9A-F]{16}",
            )
            db.add(ch_tmp)
            db.flush()
            db.rollback()
        assert get_registered_challenge_pattern_map_size() == map_before_rollback

        with app.state.session_factory() as db:
            obj = db.get(Challenge, reuse_id)
            assert obj is not None
            db.delete(obj)
            db.commit()
        assert get_registered_custom_flag_pattern_count() == MAX_ACTIVE_CUSTOM_FLAG_PATTERNS - 1

        # 3) Avoid redundant compilation on repeated reads/registrations
        comp_count = 0
        orig_comp = flags_mod.compile_safe_flag_regex

        def _spy_compile(pat: str | None):
            nonlocal comp_count
            comp_count += 1
            return orig_comp(pat)

        monkeypatch.setattr(flags_mod, "compile_safe_flag_regex", _spy_compile)
        first_cid = uuid.UUID(str(cli_admin.get("/api/v1/challenges").json()["items"][0]["id"]))
        comp_count = 0
        for _ in range(5):
            assert cli_admin.get(f"/api/v1/challenges/{first_cid}").status_code == 200
            register_custom_flag_regex(r"ADM00_[0-9A-F]{16}", challenge_id=uuid.uuid4(), enforce_limit=False)
        assert comp_count == 0
        monkeypatch.setattr(flags_mod, "compile_safe_flag_regex", orig_comp)

        # 4) Startup reconciliation clears stale patterns and restores committed active patterns
        clear_custom_flag_regexes()
        register_custom_flag_regex(r"STALE_[0-9A-F]{16}", challenge_id=None)
        with TestClient(app):
            assert get_registered_custom_flag_pattern_count() == MAX_ACTIVE_CUSTOM_FLAG_PATTERNS - 1
            reconciled_alice = fmt.format(logging.LogRecord("ctfforge", logging.INFO, "t.py", 1, "check ADM00_0011223344556677 STALE_0011223344556677", (), None))
            assert "ADM00_0011223344556677" not in reconciled_alice

        # 5) Concurrency stress test on registry lifecycle
        clear_custom_flag_regexes()
        errs: list[str] = []

        def _worker(tid: int) -> None:
            try:
                for step in range(80):
                    cid = f"worker-{tid}-{step % 8}"
                    register_custom_flag_regex(f"TH{tid:01d}_{step % 4:02d}_[0-9A-F]{{8}}", challenge_id=cid)
                    _ = fmt.format(logging.LogRecord("ctfforge", logging.INFO, "t.py", 1, f"TH{tid:01d}_{step % 4:02d}_DEADBEEF", (), None))
                    if step % 3 == 0:
                        unregister_custom_flag_regex(cid)
            except BaseException as exc:  # pragma: no cover
                errs.append(repr(exc))

        threads = [threading.Thread(target=_worker, args=(i,)) for i in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert not errs
        assert get_registered_challenge_pattern_map_size() <= 32
        reconcile_custom_flag_regexes([])
        assert get_registered_challenge_pattern_map_size() == 0
    finally:
        clear_custom_flag_regexes()


def test_h5_new_06_bounded_ioc_extraction_and_persisted_payload_size(
    app: object,
    member_client: tuple[TestClient, str],
) -> None:
    """H5-NEW-06: Bound hex/Base64/IOC candidate lengths and aggregate payload size before persistence."""
    import json

    from fastapi import FastAPI

    from app.db.models import AnalysisRun

    assert isinstance(app, FastAPI)
    cli, csrf = member_client

    ch_id = cli.post(
        "/api/v1/challenges",
        json={"title": "H5BoundedIOCs", "category": "forensics"},
        headers={"X-CSRF-Token": csrf},
    ).json()["id"]

    def _upload_inspect(name: str, payload: bytes) -> tuple[dict[str, object], int, int]:
        up = cli.post(
            f"/api/v1/challenges/{ch_id}/files",
            files={"file": (name, payload, "application/octet-stream")},
            headers={"X-CSRF-Token": csrf},
        )
        assert up.status_code == 201
        fid = uuid.UUID(str(up.json()["id"]))
        ar = cli.get(f"/api/v1/challenges/{ch_id}/files/{fid}/analysis")
        assert ar.status_code == 200
        api_bytes = len(ar.content)
        with app.state.session_factory() as db:
            run = db.scalar(select(AnalysisRun).where(AnalysisRun.file_id == fid))
            assert run is not None
            rows = db.scalars(select(AnalysisResult).where(AnalysisResult.run_id == run.id)).all()
            str_row = next(r for r in rows if r.section == "strings")
            db_bytes = len(json.dumps(str_row.payload_json))
        return ar.json(), db_bytes, api_bytes

    # 2 MB continuous 'A' + long continuous hex/Base64 + many repeated candidates + embedded flag + ordinary short IOCs
    long_hex = "deadbeef" * 250
    long_b64 = "QWxhZGRpbjpvcGVuIHNlc2FtZQ==".replace("=", "A") * 80
    embedded_secret = "CTF{" + "ioc_embedded_secret_99}"
    repeated_short = "\x00".join(["0123456789abcdef0123"] * 60)
    short_hex = "cafebabe00112233445566778899aabb"
    short_b64 = "U29tZVNob3J0QjY0VmFsczEh"  # base64("SomeShortB64Vals!!")

    _, db_sz_2m, api_sz_2m = _upload_inspect("all_a_2mb.bin", b"A" * 2_000_000)
    assert db_sz_2m < 16_384
    assert api_sz_2m < 32_768

    mixed_blob = (
        f"short_hex {short_hex}\x00"
        f"short_b64 {short_b64}\x00"
        f"{long_hex}\x00"
        f"{long_b64}\x00"
        f"{'0'*300}{embedded_secret}{'1'*300}\x00"
        f"{repeated_short}"
    ).encode("ascii")
    aj, db_sz, api_sz = _upload_inspect("bounded_iocs.bin", mixed_blob)
    assert db_sz < 16_384
    assert api_sz < 32_768
    str_sec = next(r["payload_json"] for r in aj["results"] if r["section"] == "strings")  # type: ignore[index]
    assert str_sec["iocs_meta"]["truncated"] is True
    assert str_sec["iocs_meta"]["omitted_oversized_count"] >= 2
    assert short_hex in str_sec["iocs"]["hex_candidates"]
    assert short_b64 in str_sec["iocs"]["base64_candidates"]
    assert all(len(v) <= 256 for v in str_sec["iocs"]["hex_candidates"])
    assert all(len(v) <= 256 for v in str_sec["iocs"]["base64_candidates"])
    assert "ioc_embedded_secret_99" not in json.dumps(aj)


def test_h5_new_07_cancel_completion_race_and_sse_replay(
    app: object,
    member_client: tuple[TestClient, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """H5-NEW-07: Accepted cancellation cannot be overwritten by racing worker; completed jobs cannot be overwritten by cancel."""
    import threading

    from fastapi import FastAPI

    from app.db.models import Challenge, Job
    from app.jobs.backend import execute_persisted_job
    from runner.executor import ExecutionResult

    assert isinstance(app, FastAPI)
    cli, csrf = member_client
    settings = app.state.settings

    ch_id = uuid.UUID(
        str(
            cli.post(
                "/api/v1/challenges",
                json={"title": "H5CancelRace", "category": "misc"},
                headers={"X-CSRF-Token": csrf},
            ).json()["id"]
        )
    )
    fid = uuid.UUID(
        str(
            cli.post(
                f"/api/v1/challenges/{ch_id}/files",
                files={"file": ("race.bin", b"race\n", "text/plain")},
                headers={"X-CSRF-Token": csrf},
            ).json()["id"]
        )
    )

    with app.state.session_factory() as db:
        ch_row = db.get(Challenge, ch_id)
        assert ch_row is not None
        owner_id = ch_row.created_by

        def _new_job() -> uuid.UUID:
            j = Job(
                challenge_id=ch_id,
                file_id=fid,
                created_by=owner_id,
                tool_id="strings",
                worker_profile="offline",
                status="queued",
                params_json={},
                equivalent_cli="strings ./target_artifact",
                stdout_preview="",
                stderr_preview="",
                is_truncated=False,
            )
            db.add(j)
            db.commit()
            return j.id

        jid_race = _new_job()
        jid_done = _new_job()

    # 1) Worker finalizing while POST /cancel runs -> status must remain 'cancelled' everywhere, SSE replay returns full redacted output
    in_run = threading.Event()
    proceed = threading.Event()

    def _racing_run(**kwargs: object) -> ExecutionResult:
        cb = kwargs["on_output_chunk"]
        assert callable(cb)
        cb("stdout", "race_complete_line CTF{race_complete_secret}\nrace_partial CTF{race_partial_cut")
        in_run.set()
        assert proceed.wait(timeout=3.0)
        return ExecutionResult(
            status="succeeded",
            exit_code=0,
            stdout="race_complete_line CTF{race_complete_secret}\nrace_partial CTF{race_partial_cut",
            stderr="",
            is_truncated=False,
        )

    monkeypatch.setattr("app.jobs.backend.run_tool_job", _racing_run)
    t_w = threading.Thread(
        target=execute_persisted_job,
        args=(jid_race,),
        kwargs={
            "session_factory": app.state.session_factory,
            "settings": settings,
            "event_bus": app.state.job_event_bus,
            "cancel_flags": app.state.job_backend._cancel_flags,
        },
        daemon=True,
    )
    t_w.start()
    assert in_run.wait(timeout=3.0)

    c1 = cli.post(f"/api/v1/jobs/{jid_race}/cancel", headers={"X-CSRF-Token": csrf})
    c2 = cli.post(f"/api/v1/jobs/{jid_race}/cancel", headers={"X-CSRF-Token": csrf})
    assert c1.status_code == 200 and c1.json()["status"] == "cancelled"
    assert c2.status_code == 200 and c2.json()["status"] == "cancelled"
    proceed.set()
    t_w.join(timeout=5.0)

    get_r = cli.get(f"/api/v1/jobs/{jid_race}")
    assert get_r.status_code == 200 and get_r.json()["status"] == "cancelled"
    replay_r = cli.get(f"/api/v1/jobs/{jid_race}/stream")
    assert replay_r.status_code == 200
    assert "cancelled" in replay_r.text
    assert "race_complete_line CTF{***REDACTED***}" in replay_r.text
    assert "race_complete_secret" not in replay_r.text
    assert "race_partial_cut" not in replay_r.text

    # 2) Worker completes before cancel -> POST /cancel must NOT overwrite 'succeeded'
    monkeypatch.setattr(
        "app.jobs.backend.run_tool_job",
        lambda **kwargs: ExecutionResult(status="succeeded", exit_code=0, stdout="clean_done\n", stderr="", is_truncated=False),
    )
    execute_persisted_job(
        jid_done,
        session_factory=app.state.session_factory,
        settings=settings,
        event_bus=app.state.job_event_bus,
        cancel_flags=app.state.job_backend._cancel_flags,
    )
    c_late = cli.post(f"/api/v1/jobs/{jid_done}/cancel", headers={"X-CSRF-Token": csrf})
    assert c_late.status_code == 200 and c_late.json()["status"] == "succeeded"
    rep_done = cli.get(f"/api/v1/jobs/{jid_done}/stream")
    assert "succeeded" in rep_done.text and "clean_done" in rep_done.text


def test_h5_new_08_dict_key_redaction_and_exiftool_normalized_metadata(
    app: object,
    member_client: tuple[TestClient, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """H5-NEW-08: Redact dict keys consistently, handle collisions/depth, and scrub ExifTool-normalized flag keys."""
    import json
    import shutil

    from fastapi import FastAPI
    from PIL import PngImagePlugin

    from app.core.logging import clear_custom_flag_regexes, register_custom_flag_regex, scrub_sensitive_data
    from app.db.models import AnalysisRun
    from engines.flags import redact_flags_in_structure
    from runner.executor import ExecutionResult

    assert isinstance(app, FastAPI)
    cli, csrf = member_client

    # A) Recursive dict-key redaction, collision suffixing, non-mutation, depth cap
    orig = {
        "CTF{key_one}": {"nested": "CTF{val_one}"},
        "CTF{key_two}": {"nested": "SEKRET_{custom_val}"},
        "SEKRET_{custom_key}": [1, True, None, "SEKRET_{custom_in_list}"],
        123: "benign",
    }
    red_s = redact_flags_in_structure(orig, custom_regex=r"SEKRET_\{[a-z_]+\}")
    assert "CTF{key_one}" in orig  # Caller structure not mutated
    dumped = json.dumps(red_s)
    for secret in ("key_one", "val_one", "key_two", "custom_val", "custom_key", "custom_in_list"):
        assert secret not in dumped
    assert "CTF{***REDACTED***}" in red_s
    assert "CTF{***REDACTED***}#2" in red_s
    assert "SEKRET_{***REDACTED***}" in red_s
    assert red_s[123] == "benign"

    deep: dict[str, object] = {"k": "end"}
    for _ in range(45):
        deep = {"n": deep}
    deep_red = redact_flags_in_structure(deep)
    assert "structure truncated at safety limit" in json.dumps(deep_red)

    clear_custom_flag_regexes()
    try:
        register_custom_flag_regex(r"SEKRET_\{[a-z_]+\}", challenge_id=uuid.uuid4())
        scrubbed = scrub_sensitive_data(
            {"CTF{log_k1}": "ok", "CTF{log_k2}": "ok2", "SEKRET_{log_ck}": "val", "safe": 42}
        )
        scrub_str = json.dumps(scrubbed)
        for secret in ("log_k1", "log_k2", "log_ck"):
            assert secret not in scrub_str
        assert scrubbed["[REDACTED]"] == "ok"
        assert scrubbed["[REDACTED]#2"] == "ok2"
        assert scrubbed["[REDACTED]#3"] == "val"
        assert scrubbed["safe"] == 42
    finally:
        clear_custom_flag_regexes()

    # B) Real PNG with flag-like tEXt keywords uploaded through FastAPI (real ExifTool if available + fallback path)
    ch_id = cli.post(
        "/api/v1/challenges",
        json={"title": "H5ExifNorm", "category": "stego", "flag_format_regex": r"MYFMT\{[a-z_]+\}"},
        headers={"X-CSRF-Token": csrf},
    ).json()["id"]

    buf = io.BytesIO()
    im = Image.new("RGB", (4, 4))
    meta = PngImagePlugin.PngInfo()
    meta.add_text("Comment", "benign_comment")
    meta.add_text("Author", "alice")
    meta.add_text("CTF{png_key_secret}", "v1")
    meta.add_text("FLAG{another_key_secret}", "v2")
    meta.add_text("MYFMT{custom_brace_key}", "v3")
    im.save(buf, format="PNG", pnginfo=meta)

    def _upload_check_png(name: str) -> None:
        up = cli.post(
            f"/api/v1/challenges/{ch_id}/files",
            files={"file": (name, buf.getvalue(), "image/png")},
            headers={"X-CSRF-Token": csrf},
        )
        assert up.status_code == 201
        fid = uuid.UUID(str(up.json()["id"]))
        ar = cli.get(f"/api/v1/challenges/{ch_id}/files/{fid}/analysis")
        assert ar.status_code == 200
        api_dump = json.dumps(ar.json())
        with app.state.session_factory() as db:
            run = db.scalar(select(AnalysisRun).where(AnalysisRun.file_id == fid))
            assert run is not None
            rows = db.scalars(select(AnalysisResult).where(AnalysisResult.run_id == run.id)).all()
            db_dump = json.dumps([r.payload_json for r in rows])
        for s in (api_dump, db_dump):
            for secret in ("png_key_secret", "another_key_secret", "custom_brace_key", "CTFpng_", "FLAGanother_", "MYFMTcustom_"):
                assert secret not in s, f"Leaked normalized key {secret!r} in {name}"
            assert "benign_comment" in s
            assert "alice" in s

    if shutil.which("exiftool"):
        _upload_check_png("real_exif_keys.png")

    # Fallback path when external exiftool is unavailable or fails
    monkeypatch.setattr(
        "engines.file_analyzer.analyzer.run_tool_job",
        lambda **kwargs: ExecutionResult(status="failed", exit_code=1, stdout="", stderr="unavailable", is_truncated=False),
    )
    _upload_check_png("fallback_exif_unavailable.png")


def _mp_run_ioc_worker(raw_bytes: bytes, out_q: object) -> None:
    import time

    from engines.file_analyzer.analyzer import extract_strings_and_iocs

    try:
        t0 = time.perf_counter()
        res = extract_strings_and_iocs(raw_bytes)
        dt = time.perf_counter() - t0
        out_q.put(("ok", res, dt))  # type: ignore[attr-defined]
    except BaseException as exc:  # pragma: no cover - surfaced via queue
        out_q.put(("err", repr(exc), 0.0))  # type: ignore[attr-defined]


def _run_ioc_isolated(raw_bytes: bytes, *, timeout_seconds: float = 2.0) -> tuple[dict[str, object], float]:
    ctx = multiprocessing.get_context("forkserver")
    out_q = ctx.Queue()
    proc = _start_isolated(ctx, _mp_run_ioc_worker, (raw_bytes, out_q))
    proc.join(timeout=timeout_seconds)
    if proc.is_alive():
        proc.terminate()
        proc.join(timeout=1.0)
        pytest.fail(f"extract_strings_and_iocs timed out after {timeout_seconds}s on {len(raw_bytes)}B input")
    assert proc.exitcode == 0, f"IOC worker exited with {proc.exitcode}"
    status, payload, elapsed = out_q.get_nowait()
    if status != "ok":
        pytest.fail(f"IOC worker raised: {payload}")
    return payload, float(elapsed)


def _mp_run_email_re_worker(text: str, out_q: object) -> None:
    from engines.file_analyzer.analyzer import _EMAIL_RE

    try:
        out_q.put(("ok", [m.group(0) for m in _EMAIL_RE.finditer(text)]))  # type: ignore[attr-defined]
    except BaseException as exc:  # pragma: no cover
        out_q.put(("err", repr(exc)))  # type: ignore[attr-defined]


def test_h6_new_01_email_ioc_linear_scaling_and_redos_resistance() -> None:
    """H6-NEW-01: Email IOC extractor and _EMAIL_RE run in linear time under adversarial inputs and preserve boundary accuracy."""
    from engines.file_analyzer.analyzer import extract_strings_and_iocs

    # 1) Pathological ReDoS payloads must finish rapidly in isolated subprocesses
    res_20k, t_20k = _run_ioc_isolated(b"a." * 20_000, timeout_seconds=2.0)
    res_50k, t_50k = _run_ioc_isolated(b"a." * 50_000, timeout_seconds=2.0)
    res_1m, t_1m = _run_ioc_isolated(b"a." * 1_000_000, timeout_seconds=2.0)
    assert res_20k["iocs"]["emails"] == []  # type: ignore[index]
    assert res_50k["iocs"]["emails"] == []  # type: ignore[index]
    assert res_1m["iocs"]["emails"] == []  # type: ignore[index]
    assert t_1m < 1.5, f"2 MB adversarial input took unexpectedly long: {t_1m:.4f}s (20k={t_20k:.4f}s, 50k={t_50k:.4f}s)"

    for adv_bytes in (
        b"@" * 200_000,
        b"a@" * 200_000,
        b"a+" * 50_000,
        b"eyJaaaaaa." * 50_000,
        (b"a." * 50_000) + b"@example.com",
    ):
        adv_res, adv_dt = _run_ioc_isolated(adv_bytes, timeout_seconds=2.0)
        assert adv_dt < 1.5
        assert adv_res["iocs"]["emails"] == []  # type: ignore[index]

    # Verify bounded _EMAIL_RE itself is also linear under the isolated process timeout
    ctx = multiprocessing.get_context("forkserver")
    re_q = ctx.Queue()
    re_proc = _start_isolated(ctx, _mp_run_email_re_worker, ("a." * 50_000, re_q))
    re_proc.join(timeout=2.0)
    if re_proc.is_alive():
        re_proc.terminate()
        re_proc.join(timeout=1.0)
        pytest.fail("_EMAIL_RE timed out on adversarial input")
    assert re_proc.exitcode == 0
    re_st, re_matches = re_q.get_nowait()
    assert re_st == "ok" and re_matches == []

    # 2) Long local/domain parts must be omitted cleanly without slicing fake prefixes/suffixes
    oversized_sample = (
        ("a" * 80) + "@example.com\n" + "u@" + ("sub." * 80) + "com\n"
    ).encode("ascii")
    res_over = extract_strings_and_iocs(oversized_sample)
    assert res_over["iocs"]["emails"] == []
    assert res_over["iocs_meta"]["truncated"] is True
    assert res_over["iocs_meta"]["omitted_oversized_count"] >= 2

    # 3) Ordinary valid emails preserved & invalid edge cases rejected
    sample = (
        b"Contact alice@example.com or first.last+tag@sub.domain.co.uk and bob@corp.io.\n"
        b"Invalid: a@b .bad@ex.com bad.@ex.com a..b@ex.com a@b..com a@b.com_extra u@127.0.0.1\n"
    )
    res_valid = extract_strings_and_iocs(sample)
    assert res_valid["iocs"]["emails"] == [
        "alice@example.com",
        "first.last+tag@sub.domain.co.uk",
        "bob@corp.io",
    ]


def test_h6_new_02_executor_drain_callback_exception_fail_closed(
    app: object,
    member_client: tuple[TestClient, str],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """H6-NEW-02: Drain callback exceptions fail closed without incomplete output or raw stderr leakage."""
    import sys
    import threading
    import time

    from fastapi import FastAPI

    from app.db.models import Challenge, Job
    from app.jobs.backend import execute_persisted_job
    from app.uploads.storage import resolve_blob_path
    from runner.executor import ExecutionResult, INCOMPLETE_TERMINATION_NOTICE

    assert isinstance(app, FastAPI)
    cli, csrf = member_client
    settings = app.state.settings
    limits = ResourceLimits(
        wall_timeout_seconds=5,
        cpu_seconds=5,
        memory_mb=512,
        fsize_mb=8,
        max_output_bytes=262_144,
    )

    thread_exceptions: list[object] = []
    orig_excepthook = threading.excepthook

    def _spy_excepthook(args: object) -> None:
        thread_exceptions.append(args)
        orig_excepthook(args)

    monkeypatch.setattr(threading, "excepthook", _spy_excepthook)
    capsys.readouterr()

    # 1) Callback raises BEFORE newline on partial stdout flag
    def _boom_immediately(_stream: str, _chunk: str) -> None:
        raise RuntimeError("RAW_CB_SECRET_IMMEDIATE")

    r_imm = execute_argv(
        [
            sys.executable,
            "-c",
            'import os, time; os.write(1, b"CTF{callback_mid_flag_secret"); time.sleep(0.1)',
        ],
        cwd=tmp_path,
        limits=limits,
        on_output_chunk=_boom_immediately,
    )
    err_cap = capsys.readouterr().err
    assert r_imm.status == "failed"
    assert r_imm.drain_error is True
    assert r_imm.is_truncated is True
    assert "callback_mid_flag_secret" not in r_imm.stdout
    assert INCOMPLETE_TERMINATION_NOTICE in r_imm.stdout
    assert r_imm.error_message and "RAW_CB_SECRET_IMMEDIATE" not in r_imm.error_message
    assert "RAW_CB_SECRET_IMMEDIATE" not in err_cap
    assert not thread_exceptions

    # 2) Callback raises AFTER a complete line on stdout, with incomplete trailing flag on stderr
    seen_chunks = 0

    def _boom_on_second(stream: str, _chunk: str) -> None:
        nonlocal seen_chunks
        seen_chunks += 1
        if stream == "stderr" or seen_chunks >= 2:
            raise ValueError("RAW_CB_SECRET_SECOND")

    r_multi = execute_argv(
        [
            sys.executable,
            "-c",
            (
                'import os, time; os.write(1, b"cb_ok_line\\n"); time.sleep(0.05); '
                'os.write(1, b"CTF{cb_tail_cut_out"); os.write(2, b"FLAG{cb_tail_cut_err"); time.sleep(0.1)'
            ),
        ],
        cwd=tmp_path,
        limits=limits,
        on_output_chunk=_boom_on_second,
    )
    assert r_multi.status == "failed"
    assert r_multi.drain_error is True
    assert "cb_ok_line\n" in r_multi.stdout
    assert "cb_tail_cut_out" not in r_multi.stdout
    assert "cb_tail_cut_err" not in r_multi.stderr
    assert "RAW_CB_SECRET_SECOND" not in capsys.readouterr().err
    assert not thread_exceptions

    # 3) Child writing continuously while catching BrokenPipeError must still be killed rapidly
    t0 = time.monotonic()
    r_pipe = execute_argv(
        [
            sys.executable,
            "-c",
            (
                "import os, signal, time\n"
                "signal.signal(signal.SIGPIPE, signal.SIG_IGN)\n"
                "end = time.monotonic() + 10\n"
                "while time.monotonic() < end:\n"
                "    try:\n"
                '        os.write(1, b"CTF{broken_pipe_partial")\n'
                "    except BrokenPipeError:\n"
                "        pass\n"
                "    time.sleep(0.02)\n"
            ),
        ],
        cwd=tmp_path,
        limits=limits,
        on_output_chunk=_boom_immediately,
    )
    elapsed_pipe = time.monotonic() - t0
    assert elapsed_pipe < 2.5
    assert r_pipe.status == "failed"
    assert r_pipe.drain_error is True
    assert "broken_pipe_partial" not in r_pipe.stdout

    # 4) Fast child exiting 0 before slow callback finishes raising must STILL fail closed
    def _slow_boom(_stream: str, _chunk: str) -> None:
        time.sleep(0.05)
        raise RuntimeError("RAW_CB_SECRET_FAST_EXIT")

    r_fast = execute_argv(
        [sys.executable, "-c", 'import os; os.write(1, b"CTF{fast_exit_partial")'],
        cwd=tmp_path,
        limits=limits,
        on_output_chunk=_slow_boom,
    )
    assert r_fast.status == "failed"
    assert r_fast.drain_error is True
    assert "fast_exit_partial" not in r_fast.stdout
    assert "RAW_CB_SECRET_FAST_EXIT" not in capsys.readouterr().err

    # 5) End-to-end execute_persisted_job when event_bus.publish fails mid-stream
    ch_id = uuid.UUID(
        str(
            cli.post(
                "/api/v1/challenges",
                json={"title": "H6DrainJob", "category": "misc"},
                headers={"X-CSRF-Token": csrf},
            ).json()["id"]
        )
    )
    fid = uuid.UUID(
        str(
            cli.post(
                f"/api/v1/challenges/{ch_id}/files",
                files={"file": ("d.bin", b"data\n", "text/plain")},
                headers={"X-CSRF-Token": csrf},
            ).json()["id"]
        )
    )
    with app.state.session_factory() as db:
        ch_row = db.get(Challenge, ch_id)
        assert ch_row is not None
        j = Job(
            challenge_id=ch_id,
            file_id=fid,
            created_by=ch_row.created_by,
            tool_id="strings",
            worker_profile="offline",
            status="queued",
            params_json={},
            equivalent_cli="strings ./target_artifact",
            stdout_preview="",
            stderr_preview="",
            is_truncated=False,
        )
        db.add(j)
        db.commit()
        jid = j.id

    bus = app.state.job_event_bus
    orig_publish = bus.publish

    def _exploding_publish(key: str, event: dict[str, object]) -> None:
        if key == str(jid) and event.get("type") == "output":
            raise RuntimeError("RAW_EVENT_BUS_LEAK")
        orig_publish(key, event)

    def _fake_run(**kwargs: object) -> ExecutionResult:
        res = execute_argv(
            [
                sys.executable,
                "-c",
                'import os, time; os.write(1, b"sse_complete\\n"); time.sleep(0.03); os.write(1, b"CTF{sse_drain_cut")',
            ],
            cwd=tmp_path,
            limits=limits,
            on_output_chunk=kwargs.get("on_output_chunk"),  # type: ignore[arg-type]
            cancel_check=kwargs.get("cancel_check"),  # type: ignore[arg-type]
        )
        return ExecutionResult(
            status=res.status,
            exit_code=res.exit_code,
            stdout=res.stdout,
            stderr=res.stderr,
            is_truncated=res.is_truncated,
            error_message=res.error_message,
            equivalent_cli="strings ./target_artifact",
            normalized_params={},
            stdout_truncated=res.stdout_truncated,
            stderr_truncated=res.stderr_truncated,
            terminated_by_signal=res.terminated_by_signal,
            drain_error=res.drain_error,
        )

    monkeypatch.setattr(bus, "publish", _exploding_publish)
    monkeypatch.setattr("app.jobs.backend.run_tool_job", _fake_run)
    execute_persisted_job(
        jid,
        session_factory=app.state.session_factory,
        settings=settings,
        event_bus=bus,
        cancel_flags={},
    )
    assert "RAW_EVENT_BUS_LEAK" not in capsys.readouterr().err
    assert not thread_exceptions

    rep = cli.get(f"/api/v1/jobs/{jid}/stream")
    assert rep.status_code == 200
    assert "sse_complete" in rep.text
    assert "sse_drain_cut" not in rep.text
    assert "RAW_EVENT_BUS_LEAK" not in rep.text
    with app.state.session_factory() as db:
        row = db.get(Job, jid)
        assert row is not None
        assert row.status == "failed"
        assert row.error_message and "RAW_EVENT_BUS_LEAK" not in row.error_message
        assert "sse_drain_cut" not in (row.stdout_preview or "")
        for art in row.artifacts:
            btxt = resolve_blob_path(settings.storage_dir, art.storage_relpath).read_text(encoding="utf-8")
            assert "sse_drain_cut" not in btxt
            assert "RAW_EVENT_BUS_LEAK" not in btxt


def test_h6_new_03_registry_atomic_capacity_and_per_user_fairness(
    app: object,
    admin_client: tuple[TestClient, str],
    member_client: tuple[TestClient, str],
) -> None:
    """H6-NEW-03: Atomic commit release+register without lock-gap over-admission, rollback safety, and per-user quotas."""
    import threading

    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from app.core.crypto import hash_password
    from app.core.logging import (
        CustomFlagPatternCapacityError,
        MAX_ACTIVE_CUSTOM_FLAG_PATTERNS,
        MAX_ACTIVE_CUSTOM_FLAG_PATTERNS_PER_USER,
        apply_committed_challenge_regex_ops,
        clear_custom_flag_regexes,
        get_registered_custom_flag_pattern_count,
        get_registered_user_pattern_count,
        release_custom_flag_pattern_reservation,
        reserve_custom_flag_pattern_capacity,
    )
    from app.db.models import Challenge
    from tests.conftest import login_and_get_csrf

    assert isinstance(app, FastAPI)
    cli_admin, csrf_admin = admin_client
    cli_m1, csrf_m1 = member_client

    clear_custom_flag_regexes()
    try:
        # 1) Fair per-user quota + multi-user duplicate handling via HTTP API
        with app.state.session_factory() as db:
            m2_user = User(
                username="member2",
                email="member2@ctfforge.local",
                password_hash=hash_password("Member2Pass123!"),
                role="member",
                is_active=True,
            )
            db.add(m2_user)
            db.commit()
            db.refresh(m2_user)
            m2_id = m2_user.id

            m1_user = db.scalar(select(User).where(User.username == "member"))
            assert m1_user is not None
            m1_id = m1_user.id

        with TestClient(app) as cli_m2:
            csrf_m2 = login_and_get_csrf(cli_m2, "member2", "Member2Pass123!")

            m1_ids: list[str] = []
            for i in range(MAX_ACTIVE_CUSTOM_FLAG_PATTERNS_PER_USER):
                resp = cli_m1.post(
                    "/api/v1/challenges",
                    json={"title": f"M1Ch{i}", "category": "misc", "flag_format_regex": f"M1P{i:02d}_[0-9A-F]{{8}}"},
                    headers={"X-CSRF-Token": csrf_m1},
                )
                assert resp.status_code == 201, resp.text
                m1_ids.append(str(resp.json()["id"]))

            assert get_registered_user_pattern_count(m1_id) == MAX_ACTIVE_CUSTOM_FLAG_PATTERNS_PER_USER
            over_m1 = cli_m1.post(
                "/api/v1/challenges",
                json={"title": "M1Over", "category": "misc", "flag_format_regex": r"M1OVER_[0-9A-F]{8}"},
                headers={"X-CSRF-Token": csrf_m1},
            )
            assert over_m1.status_code == 400
            assert "per-user" in over_m1.text.lower()

            # Reusing an existing pattern by m1 is free at quota; m2 reusing m1's pattern counts toward m2's 16-pattern quota
            assert (
                cli_m1.post(
                    "/api/v1/challenges",
                    json={"title": "M1Dup", "category": "misc", "flag_format_regex": r"M1P00_[0-9A-F]{8}"},
                    headers={"X-CSRF-Token": csrf_m1},
                ).status_code
                == 201
            )
            assert (
                cli_m2.post(
                    "/api/v1/challenges",
                    json={"title": "M2ReuseM1", "category": "misc", "flag_format_regex": r"M1P00_[0-9A-F]{8}"},
                    headers={"X-CSRF-Token": csrf_m2},
                ).status_code
                == 201
            )
            assert get_registered_user_pattern_count(m2_id) == 1

            # member2 gets 15 more distinct patterns (1 + 15 = 16)
            for i in range(MAX_ACTIVE_CUSTOM_FLAG_PATTERNS_PER_USER - 1):
                resp2 = cli_m2.post(
                    "/api/v1/challenges",
                    json={"title": f"M2Ch{i}", "category": "misc", "flag_format_regex": f"M2P{i:02d}_[0-9A-F]{{8}}"},
                    headers={"X-CSRF-Token": csrf_m2},
                )
                assert resp2.status_code == 201, resp2.text

            assert get_registered_user_pattern_count(m2_id) == MAX_ACTIVE_CUSTOM_FLAG_PATTERNS_PER_USER
            over_m2 = cli_m2.post(
                "/api/v1/challenges",
                json={"title": "M2Over", "category": "misc", "flag_format_regex": r"M2OVER_[0-9A-F]{8}"},
                headers={"X-CSRF-Token": csrf_m2},
            )
            assert over_m2.status_code == 400
            # Even reusing another user's unreferenced pattern is blocked once m2 is at 16/16
            over_m2_reuse = cli_m2.post(
                "/api/v1/challenges",
                json={"title": "M2OverReuse", "category": "misc", "flag_format_regex": r"M1P01_[0-9A-F]{8}"},
                headers={"X-CSRF-Token": csrf_m2},
            )
            assert over_m2_reuse.status_code == 400

            # Startup reconciliation restores per-user ownership cleanly
            clear_custom_flag_regexes()
            with TestClient(app):
                assert get_registered_user_pattern_count(m1_id) == MAX_ACTIVE_CUSTOM_FLAG_PATTERNS_PER_USER
                assert get_registered_user_pattern_count(m2_id) == MAX_ACTIVE_CUSTOM_FLAG_PATTERNS_PER_USER
                assert (
                    cli_m1.post(
                        "/api/v1/challenges",
                        json={"title": "M1PostBootOver", "category": "misc", "flag_format_regex": r"M1BOOT_[0-9A-F]{8}"},
                        headers={"X-CSRF-Token": csrf_m1},
                    ).status_code
                    == 400
                )

            # Archiving one exclusive m1 challenge drops m1 usage by 1, allowing a new distinct pattern
            assert cli_m1.post(f"/api/v1/challenges/{m1_ids[1]}/archive", headers={"X-CSRF-Token": csrf_m1}).status_code == 200
            assert get_registered_user_pattern_count(m1_id) == MAX_ACTIVE_CUSTOM_FLAG_PATTERNS_PER_USER - 1
            assert (
                cli_m1.post(
                    "/api/v1/challenges",
                    json={"title": "M1Refill", "category": "misc", "flag_format_regex": r"M1NEW_[0-9A-F]{8}"},
                    headers={"X-CSRF-Token": csrf_m1},
                ).status_code
                == 201
            )

        # 2) Admin fills up to 63, then race deterministic final slot, uncommitted update & rollback
        current_count = get_registered_custom_flag_pattern_count()
        adm_ch_ids: list[str] = []
        for idx in range(MAX_ACTIVE_CUSTOM_FLAG_PATTERNS - 1 - current_count):
            ra = cli_admin.post(
                "/api/v1/challenges",
                json={"title": f"AdmFill{idx}", "category": "misc", "flag_format_regex": f"AF{idx:02d}_[0-9A-F]{{8}}"},
                headers={"X-CSRF-Token": csrf_admin},
            )
            assert ra.status_code == 201, ra.text
            adm_ch_ids.append(str(ra.json()["id"]))
        assert get_registered_custom_flag_pattern_count() == MAX_ACTIVE_CUSTOM_FLAG_PATTERNS - 1

        # Concurrent HTTP threads racing at slot #64 must NEVER exceed 64 distinct patterns
        race_results: list[int] = []
        race_lock = threading.Lock()
        barrier = threading.Barrier(6)

        def _race_final_slot(k: int) -> None:
            barrier.wait()
            rr = cli_admin.post(
                "/api/v1/challenges",
                json={"title": f"Race64_{k}", "category": "misc", "flag_format_regex": f"RACE64_{k:02d}_[0-9A-F]{{8}}"},
                headers={"X-CSRF-Token": csrf_admin},
            )
            with race_lock:
                race_results.append(rr.status_code)

        threads = [threading.Thread(target=_race_final_slot, args=(k,)) for k in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert race_results.count(201) == 1
        assert race_results.count(400) == 5
        assert get_registered_custom_flag_pattern_count() == MAX_ACTIVE_CUSTOM_FLAG_PATTERNS

        # Atomic reservation release + register under one lock never creates a 65th slot window
        last_cid = adm_ch_ids[-1]
        reserve_custom_flag_pattern_capacity("r-same-cap", r"AF00_[0-9A-F]{8}", challenge_id=last_cid)
        assert get_registered_custom_flag_pattern_count() == MAX_ACTIVE_CUSTOM_FLAG_PATTERNS

        # Uncommitted replacement must NOT allow a second transaction to admit pattern #65
        with pytest.raises(CustomFlagPatternCapacityError):
            reserve_custom_flag_pattern_capacity("r-sneaky-65", r"SNEAK65_[0-9A-F]{8}")
        release_custom_flag_pattern_reservation("r-same-cap")
        assert get_registered_custom_flag_pattern_count() == MAX_ACTIVE_CUSTOM_FLAG_PATTERNS

        # Concurrent DB update rollback preserves count == 64; committed replacement to existing pattern frees 1 slot -> 63
        target_uuid = uuid.UUID(last_cid)
        with app.state.session_factory() as db_u:
            ch_u = db_u.get(Challenge, target_uuid)
            assert ch_u is not None
            ch_u.flag_format_regex = r"AF00_[0-9A-F]{8}"
            db_u.flush()
            reserve_custom_flag_pattern_capacity("r-u-rb", ch_u.flag_format_regex, challenge_id=ch_u.id)
            db_u.info["_flag_regex_reservation_key"] = "r-u-rb"
            with pytest.raises(CustomFlagPatternCapacityError):
                reserve_custom_flag_pattern_capacity("r-while-uncommitted", r"OVER65_[0-9A-F]{8}")
            db_u.rollback()
        assert get_registered_custom_flag_pattern_count() == MAX_ACTIVE_CUSTOM_FLAG_PATTERNS

        apply_committed_challenge_regex_ops({str(target_uuid): ("upsert", r"AF00_[0-9A-F]{8}", None)})
        assert get_registered_custom_flag_pattern_count() == MAX_ACTIVE_CUSTOM_FLAG_PATTERNS - 1
    finally:
        clear_custom_flag_regexes()


def test_h6_new_04_recursive_redactors_short_circuit_max_nodes() -> None:
    """H6-NEW-04: Recursive redactors stop iterating loops at max_nodes/max_depth with a single sentinel and no mutation."""
    import time

    from app.core.logging import scrub_sensitive_data
    from engines.file_analyzer.analyzer import _redact_untrusted_structure
    from engines.flags import redact_flags_in_structure

    wide_list = ["CTF{first_secret_item}"] + [f"item_{i}" for i in range(199_999)]
    wide_dict = {"CTF{first_key}": "CTF{val_1}", "__truncated__": "preserve_user_key"}
    wide_dict.update({f"safe_k_{i}": f"v_{i}" for i in range(100_000)})

    # 1) All three redactors short-circuit wide lists & dicts rapidly
    t0 = time.perf_counter()
    red_list = redact_flags_in_structure(wide_list, max_nodes=500)
    assert isinstance(red_list, list) and len(red_list) <= 500
    assert red_list[0] == "CTF{***REDACTED***}"
    assert red_list[-1] == "[structure truncated at safety limit]"
    assert len(wide_list) == 200_000 and wide_list[0] == "CTF{first_secret_item}"

    red_default_list = redact_flags_in_structure(wide_list)
    assert isinstance(red_default_list, list) and len(red_default_list) == 50_000
    assert (time.perf_counter() - t0) < 1.5

    scrub_list = scrub_sensitive_data(wide_list, max_nodes=500)
    assert isinstance(scrub_list, list) and len(scrub_list) <= 500
    assert scrub_list[0] == "[REDACTED]"
    assert scrub_list[-1] == "[structure truncated at safety limit]"

    meta_list = _redact_untrusted_structure(wide_list, max_nodes=500)
    assert isinstance(meta_list, list) and len(meta_list) <= 500
    assert meta_list[0] == "CTF{***REDACTED***}"
    assert meta_list[-1] == "[metadata truncated at safety limit]"

    for fn, trunc_val in (
        (redact_flags_in_structure, "[structure truncated at safety limit]"),
        (scrub_sensitive_data, "[structure truncated at safety limit]"),
        (_redact_untrusted_structure, "[metadata truncated at safety limit]"),
    ):
        d_out = fn(wide_dict, max_nodes=300)  # type: ignore[operator]
        assert isinstance(d_out, dict)
        assert len(d_out) <= 300
        assert d_out["__truncated__"] == "preserve_user_key"
        assert d_out["__truncated__#2"] == trunc_val
        assert "first_key" not in str(d_out) and "val_1" not in str(d_out)
        assert "CTF{first_key}" in wide_dict

    # 2) Exact boundary (max_nodes fits vs max_nodes + 1 emits 1 sentinel)
    exact_fit = redact_flags_in_structure(["a", "b", "c"], max_nodes=4)
    assert exact_fit == ["a", "b", "c"]
    one_over = redact_flags_in_structure(["a", "b", "c", "d"], max_nodes=4)
    assert one_over == ["a", "b", "c", "[structure truncated at safety limit]"]

    # 3) Wide container right at depth == max_depth emits ONE sentinel, never N sentinels
    at_max_depth = {"level1": ["x"] * 5000}
    depth_red = redact_flags_in_structure(at_max_depth, max_depth=1)
    assert depth_red == {"level1": "[structure truncated at safety limit]"}
    depth_scrub = scrub_sensitive_data(at_max_depth, max_depth=1)
    assert depth_scrub == {"level1": "[structure truncated at safety limit]"}
    depth_meta = _redact_untrusted_structure(at_max_depth, max_depth=1)
    assert depth_meta == {"level1": "[metadata truncated at safety limit]"}


def test_h6_new_05_metadata_edge_cases_spaces_and_pillow_failure_fail_closed(
    app: object,
    member_client: tuple[TestClient, str],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """H6-NEW-05: Redact default space-containing flags and fail closed on non-standard ExifTool keys when Pillow fails."""
    import json
    import shutil

    from fastapi import FastAPI
    from PIL import PngImagePlugin

    from app.core.logging import JsonFormatter, scrub_sensitive_data
    from app.db.models import AnalysisRun
    from engines.file_analyzer.analyzer import extract_metadata
    from engines.flags import redact_flags_in_structure, redact_flags_in_text
    from runner.executor import ExecutionResult

    assert isinstance(app, FastAPI)
    cli, csrf = member_client

    # 1) Default CTF/HTB flags containing spaces are redacted everywhere consistently
    space_flag = "CTF{space secret 33}"
    htb_space = "HTB{two word flag 44}"
    assert redact_flags_in_text(space_flag) == "CTF{***REDACTED***}"
    assert redact_flags_in_text(htb_space) == "HTB{***REDACTED***}"
    assert redact_flags_in_structure({space_flag: htb_space}) == {"CTF{***REDACTED***}": "HTB{***REDACTED***}"}
    assert "space secret 33" not in json.dumps(scrub_sensitive_data({"k": space_flag}))

    # 2) Decompression-bomb Pillow failure + custom colon-requiring regex -> fail closed on non-standard ExifTool keys
    custom_colon_rx = r"MYFMT\{[a-z]+:[a-z]+\}"
    ch_id = cli.post(
        "/api/v1/challenges",
        json={"title": "H6MetaEdge", "category": "stego", "flag_format_regex": custom_colon_rx},
        headers={"X-CSRF-Token": csrf},
    ).json()["id"]

    buf = io.BytesIO()
    im = Image.new("RGB", (4, 4))
    meta = PngImagePlugin.PngInfo()
    meta.add_text("Comment", f"benign_note {space_flag}")
    meta.add_text("Author", "alice")
    meta.add_itxt("Title", htb_space)
    meta.add_text("CompressedNote", "zip_txt_ok", zip=True)
    meta.add_text("MYFMT{parta:partb}", "custom_val_1")
    meta.add_text("MYFMT{partc:partd}", "custom_val_2")
    im.save(buf, format="PNG", pnginfo=meta)
    png_bytes = buf.getvalue()

    def _raise_bomb(*_args: object, **_kwargs: object) -> object:
        raise Image.DecompressionBombError("simulated bomb")

    # Mock ExifTool returning standard harmless keys AND irreversible custom-normalized / unknown keys
    fake_exif_payload = json.dumps(
        [
            {
                "SourceFile": "./target_artifact",
                "FileType": "PNG",
                "ImageWidth": 50000,
                "ImageHeight": 50000,
                "Author": "alice",
                "Comment": f"benign_note {space_flag}",
                "MYFMTpartapartb": "v1",
                "MYFMTpartcpartd": "v2",
                "CTFspacesecret33": "v3",
                "IrreversibleUnknownKey": "v4",
            }
        ]
    )

    monkeypatch.setattr(Image, "open", _raise_bomb)
    monkeypatch.setattr(
        "engines.file_analyzer.analyzer.run_tool_job",
        lambda **kwargs: (
            ExecutionResult(status="succeeded", exit_code=0, stdout=fake_exif_payload, stderr="", is_truncated=False)
            if kwargs.get("tool_id") == "exiftool"
            else ExecutionResult(status="succeeded", exit_code=0, stdout="", stderr="", is_truncated=False)
        ),
    )

    up = cli.post(
        f"/api/v1/challenges/{ch_id}/files",
        files={"file": ("bomb_mock.png", png_bytes, "image/png")},
        headers={"X-CSRF-Token": csrf},
    )
    assert up.status_code == 201, up.text
    fid = uuid.UUID(str(up.json()["id"]))
    ar = cli.get(f"/api/v1/challenges/{ch_id}/files/{fid}/analysis")
    assert ar.status_code == 200
    api_dump = json.dumps(ar.json())
    with app.state.session_factory() as db:
        run = db.scalar(select(AnalysisRun).where(AnalysisRun.file_id == fid))
        assert run is not None
        rows = db.scalars(select(AnalysisResult).where(AnalysisResult.run_id == run.id)).all()
        db_dump = json.dumps([r.payload_json for r in rows])

    for dump_str in (api_dump, db_dump):
        for forbidden in (
            "MYFMTpartapartb",
            "MYFMTpartcpartd",
            "partapartb",
            "partcpartd",
            "CTFspacesecret33",
            "spacesecret33",
            "space secret 33",
            "two word flag 44",
            "IrreversibleUnknownKey",
        ):
            assert forbidden not in dump_str
        assert "[REDACTED_METADATA_KEY]" in dump_str
        assert "benign_note CTF{***REDACTED***}" in dump_str
        assert '"Author": "alice"' in dump_str
        assert '"ImageWidth": 50000' in dump_str
        assert '"FileType": "PNG"' in dump_str

    # Direct extract_metadata check with real exiftool (if installed) under Pillow DecompressionBombError
    if shutil.which("exiftool"):
        monkeypatch.undo()
        real_png_path = tmp_path / "real_bomb.png"
        real_png_path.write_bytes(png_bytes)
        monkeypatch.setattr(Image, "open", _raise_bomb)
        direct_meta = extract_metadata(
            real_png_path,
            "png",
            tmp_path,
            True,
            flag_regex=custom_colon_rx,
        )
        direct_surface_dump = json.dumps(
            {
                "pillow": direct_meta["pillow"],
                "pillow_warning": direct_meta["pillow_warning"],
                "exiftool": direct_meta["exiftool"],
                "binwalk_summary": direct_meta["binwalk_summary"],
            }
        )
        assert direct_meta["pillow"] is None
        assert direct_meta["pillow_warning"] is not None
        assert space_flag in direct_meta["_flag_candidates"]
        assert "partapartb" not in direct_surface_dump
        assert "partcpartd" not in direct_surface_dump
        assert "MYFMT" not in direct_surface_dump
        assert "space secret 33" not in direct_surface_dump
        assert "two word flag 44" not in direct_surface_dump
        assert "alice" in direct_surface_dump
        assert "PNG" in direct_surface_dump
        monkeypatch.undo()

        # And when Pillow succeeds on real PNG with spaces + tEXt/iTXt/zTXt + real exiftool
        up_real = cli.post(
            f"/api/v1/challenges/{ch_id}/files",
            files={"file": ("real_spaces_meta.png", png_bytes, "image/png")},
            headers={"X-CSRF-Token": csrf},
        )
        assert up_real.status_code == 201
        fid_real = uuid.UUID(str(up_real.json()["id"]))
        ar_real = cli.get(f"/api/v1/challenges/{ch_id}/files/{fid_real}/analysis")
        real_dump = json.dumps(ar_real.json())
        for forbidden in ("space secret 33", "two word flag 44", "partapartb", "partcpartd", "MYFMTpart"):
            assert forbidden not in real_dump
        assert "alice" in real_dump
        assert "zip_txt_ok" in real_dump
        _ = JsonFormatter


def test_h7_new_01_exiftool_tag_prefix_xmp_long_key_and_prefixless_custom_regex(
    app: object,
    member_client: tuple[TestClient, str],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """H7-NEW-01: Redact Tag-prefixed 21F/digit/underscore keys, prefixless custom regexes, XMP tags, and >4096-char padded keys."""
    import json
    import shutil

    from fastapi import FastAPI
    from PIL import PngImagePlugin

    from app.core.logging import clear_custom_flag_regexes
    from app.db.models import AnalysisRun
    from engines.flags import extract_custom_literal_prefixes
    from runner.executor import ExecutionResult

    assert isinstance(app, FastAPI)
    cli, csrf = member_client

    # Verify prefix extraction for digit-, underscore-, and punctuation-leading custom regexes
    assert extract_custom_literal_prefixes(r"2026CTF\{[a-z]+:[a-z]+\}") == ("2026ctf",)
    assert extract_custom_literal_prefixes(r"_FMT\{[a-z]+:[a-z]+\}") == ("fmt",)
    assert extract_custom_literal_prefixes(r":FMT:\{[a-z]+:[a-z]+\}") == ("fmt",)
    assert extract_custom_literal_prefixes(r"(?:_A|_B)\{[a-z]+:[a-z]+\}") == ("a", "b")
    assert extract_custom_literal_prefixes(r"\{[a-z]+:[a-z]+\}") == ()

    # Clean minimal PNG fixture carrying tEXt + zTXt + XMP iTXt tags
    def _build_edge_png(custom_text_tag: str) -> bytes:
        b = io.BytesIO()
        im = Image.new("RGB", (4, 4))
        info = PngImagePlugin.PngInfo()
        info.add_text("Comment", "safe_comment_ok")
        info.add_text("Author", "alice")
        info.add_text("CompressedNote", "zip_txt_ok", zip=True)
        info.add_text("21F{default_21f_secret}", "v_21f")
        info.add_text(custom_text_tag, "v_custom")
        xmp_xml = (
            '<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?>'
            '<x:xmpmeta xmlns:x="adobe:ns:meta/">'
            '<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#" xmlns:custom="http://example.com/ns/">'
            '<rdf:Description rdf:about="" custom:MYFMTpartapartb="xmp_v1" custom:_FMTpartcpartd="xmp_v2" custom:CTF_xmp_secret="xmp_v3" custom:XmpNote="CTF{xmp_value_secret}"/>'
            "</rdf:RDF></x:xmpmeta><?xpacket end=\"w\"?>"
        )
        info.add_itxt("XML:com.adobe.xmp", xmp_xml)
        im.save(b, format="PNG", pnginfo=info)
        return b.getvalue()

    def _assert_clean_analysis(
        ch_id: str,
        fid: str,
        forbidden_full: tuple[str, ...],
        forbidden_exif: tuple[str, ...] = (),
    ) -> dict[str, object]:
        ar = cli.get(f"/api/v1/challenges/{ch_id}/files/{fid}/analysis")
        assert ar.status_code == 200
        body = ar.json()
        api_dump = json.dumps(body)
        api_meta = next(r["payload_json"] for r in body["results"] if r["section"] == "metadata")
        with app.state.session_factory() as db:
            run = db.scalar(select(AnalysisRun).where(AnalysisRun.file_id == uuid.UUID(fid)))
            assert run is not None
            rows = db.scalars(select(AnalysisResult).where(AnalysisResult.run_id == run.id)).all()
            db_dump = json.dumps([r.payload_json for r in rows])
            db_meta = next(r.payload_json for r in rows if r.section == "metadata")

        for dump_s in (api_dump, db_dump):
            for bad in forbidden_full:
                assert bad not in dump_s, f"Leaked {bad!r} in analysis payload"
            assert "safe_comment_ok" in dump_s
            assert "alice" in dump_s
        for exif_dump in (json.dumps(api_meta["exiftool"]), json.dumps(db_meta["exiftool"])):
            for bad in forbidden_exif:
                assert bad not in exif_dump, f"Leaked ExifTool key {bad!r} in metadata payload"
        return body

    clear_custom_flag_regexes()
    try:
        # 1) Real ExifTool end-to-end checks (when installed) across underscore, digit, and punctuation-only regexes
        if shutil.which("exiftool"):
            cases = (
                (
                    r"_FMT\{[a-z]+:[a-z]+\}",
                    "_FMT{partx:party}",
                    ("default_21f_secret", "Tag21F", "Tag_FMT", "partx", "party", "xmp_value_secret"),
                    ("partapartb", "partcpartd", "xmp_secret", "MYFMTpartapartb"),
                ),
                (
                    r"2026CTF\{[a-z]+:[a-z]+\}",
                    "2026CTF{digita:digitb}",
                    ("default_21f_secret", "Tag21F", "Tag2026CTF", "digita", "digitb", "xmp_value_secret"),
                    ("partapartb", "partcpartd", "xmp_secret", "Tag2026CTF"),
                ),
                (
                    r":FMT:\{[a-z]+:[a-z]+\}",
                    ":FMT:{colona:colonb}",
                    ("default_21f_secret", "Tag21F", "colona", "colonb", "xmp_value_secret"),
                    ("partapartb", "partcpartd", "xmp_secret", "colonb"),
                ),
                (
                    r"\{[a-z]+:[a-z]+\}",
                    "{braceonly:secret}",
                    ("default_21f_secret", "Tag21F", "braceonly", "Braceonlysecret", "xmp_value_secret"),
                    ("partapartb", "partcpartd", "xmp_secret", "Braceonlysecret"),
                ),
            )
            for idx, (rx, tag_k, bad_full, bad_exif) in enumerate(cases):
                ch_id = cli.post(
                    "/api/v1/challenges",
                    json={"title": f"RealMetaH7_{idx}", "category": "stego", "flag_format_regex": rx},
                    headers={"X-CSRF-Token": csrf},
                ).json()["id"]
                png_data = _build_edge_png(tag_k)
                up = cli.post(
                    f"/api/v1/challenges/{ch_id}/files",
                    files={"file": (f"edge_{idx}.png", png_data, "image/png")},
                    headers={"X-CSRF-Token": csrf},
                )
                assert up.status_code == 201, up.text
                body = _assert_clean_analysis(ch_id, up.json()["id"], bad_full, bad_exif)
                meta_section = next(r["payload_json"] for r in body["results"] if r["section"] == "metadata")
                if idx < 3:
                    assert meta_section["pillow"]["info"]["CompressedNote"] == "zip_txt_ok"
                # Flag extraction still vaulted masked default 21F candidate cleanly
                flags_res = cli.get(f"/api/v1/challenges/{ch_id}/flags").json()["items"]
                assert any(f["value_masked"] == "21F{***REDACTED***}" for f in flags_res)
                assert "default_21f_secret" not in json.dumps(flags_res)

        # 2) Deterministic mocked test covering >4096-char space-padded Pillow key + ExifTool correlation & unexpected keys (both Pillow OK and Bomb fail)
        ch_pad = cli.post(
            "/api/v1/challenges",
            json={"title": "PaddedKeyH7", "category": "stego", "flag_format_regex": r"_FMT\{[a-z]+:[a-z]+\}"},
            headers={"X-CSRF-Token": csrf},
        ).json()["id"]

        long_padded_key = (" " * 4090) + "prefix_CTF{padded_long_key_secret}"

        class _FakeImg:
            format = "PNG"
            mode = "RGB"
            width = 4
            height = 4
            n_frames = 1

            def __init__(self, info_dict: dict[str, str]) -> None:
                self.info = info_dict

            def __enter__(self) -> object:
                return self

            def __exit__(self, *_a: object) -> None:
                return None

        mock_exif_json = json.dumps(
            [
                {
                    "SourceFile": "./target_artifact",
                    "FileType": "PNG",
                    "ImageWidth": 4,
                    "Author": "alice",
                    "Comment": "safe_comment_ok CTF{space secret 99}",
                    "CompressedNote": "zip_txt_ok",
                    "Tag21Fdefault_21f_secret": "v1",
                    "Tag_FMTpartapartb": "v2",
                    "prefix_CTFpadded_long_key_secret": "v3",
                    "UnexpectedTransformedTag": "v4",
                }
            ]
        )

        # 2a) Pillow succeeds with a >4096-char padded key
        monkeypatch.setattr(
            Image,
            "open",
            lambda *_a, **_kw: _FakeImg(
                {
                    "Comment": "safe_comment_ok",
                    "Author": "alice",
                    "CompressedNote": "zip_txt_ok",
                    long_padded_key: "v3",
                }
            ),
        )
        monkeypatch.setattr(
            "engines.file_analyzer.analyzer.run_tool_job",
            lambda **kwargs: (
                ExecutionResult(status="succeeded", exit_code=0, stdout=mock_exif_json, stderr="", is_truncated=False)
                if kwargs.get("tool_id") == "exiftool"
                else ExecutionResult(status="succeeded", exit_code=0, stdout="", stderr="", is_truncated=False)
            ),
        )
        plain_buf = io.BytesIO()
        Image.new("RGB", (4, 4)).save(plain_buf, format="PNG")
        min_png = plain_buf.getvalue()
        up_mock_ok = cli.post(
            f"/api/v1/challenges/{ch_pad}/files",
            files={"file": ("padded_ok.png", min_png, "image/png")},
            headers={"X-CSRF-Token": csrf},
        )
        assert up_mock_ok.status_code == 201, up_mock_ok.text
        _assert_clean_analysis(
            ch_pad,
            up_mock_ok.json()["id"],
            (
                "default_21f_secret",
                "Tag21F",
                "Tag_FMT",
                "partapartb",
                "padded_long_key_secret",
                "UnexpectedTransformedTag",
                "space secret 99",
            ),
        )
        # Verify the long-key flag was encrypted cleanly in Flag table (masked in list, plain via reveal)
        fl_items = cli.get(f"/api/v1/challenges/{ch_pad}/flags").json()["items"]
        assert len(fl_items) >= 2
        revealed_vals = [
            cli.get(f"/api/v1/challenges/{ch_pad}/flags/{item['id']}/reveal").json()["value"]
            for item in fl_items
        ]
        assert "CTF{padded_long_key_secret}" in revealed_vals

        # 2b) Pillow fails with DecompressionBombError on the same ExifTool JSON
        monkeypatch.setattr(
            Image,
            "open",
            lambda *_a, **_kw: (_ for _ in ()).throw(Image.DecompressionBombError("bomb")),
        )
        up_mock_bomb = cli.post(
            f"/api/v1/challenges/{ch_pad}/files",
            files={"file": ("padded_bomb.png", min_png, "image/png")},
            headers={"X-CSRF-Token": csrf},
        )
        assert up_mock_bomb.status_code == 201, up_mock_bomb.text
        _assert_clean_analysis(
            ch_pad,
            up_mock_bomb.json()["id"],
            (
                "default_21f_secret",
                "Tag21F",
                "Tag_FMT",
                "partapartb",
                "padded_long_key_secret",
                "UnexpectedTransformedTag",
                "space secret 99",
            ),
        )
        _ = tmp_path
    finally:
        clear_custom_flag_regexes()


def test_h7_new_02_two_user_sponsorship_handoff_blocked_and_quota_invariants(
    app: object,
    admin_client: tuple[TestClient, str],
    member_client: tuple[TestClient, str],
) -> None:
    """H7-NEW-02: Block 2-user collaborative quota bypass while preserving shared global count and ownership."""
    import threading

    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from app.core.crypto import hash_password
    from app.core.logging import (
        MAX_ACTIVE_CUSTOM_FLAG_PATTERNS,
        MAX_ACTIVE_CUSTOM_FLAG_PATTERNS_PER_USER,
        apply_committed_challenge_regex_ops,
        clear_custom_flag_regexes,
        get_registered_custom_flag_pattern_count,
        get_registered_user_pattern_count,
        reserve_custom_flag_pattern_capacity,
    )
    from app.db.models import Challenge
    from app.jobs.backend import execute_persisted_job
    from tests.conftest import login_and_get_csrf

    assert isinstance(app, FastAPI)
    cli_admin, csrf_admin = admin_client
    cli_m1, csrf_m1 = member_client

    clear_custom_flag_regexes()
    try:
        with app.state.session_factory() as db:
            m2 = User(username="h7_m2", email="h7_m2@ctfforge.local", password_hash=hash_password("Member2Pass123!"), role="member", is_active=True)
            m3 = User(username="h7_m3", email="h7_m3@ctfforge.local", password_hash=hash_password("Member3Pass123!"), role="member", is_active=True)
            db.add_all([m2, m3])
            db.commit()
            db.refresh(m2)
            db.refresh(m3)
            m2_id, m3_id = m2.id, m3.id
            m1 = db.scalar(select(User).where(User.username == "member"))
            assert m1 is not None
            m1_id = m1.id

        with TestClient(app) as cli_m2, TestClient(app) as cli_m3:
            csrf_m2 = login_and_get_csrf(cli_m2, "h7_m2", "Member2Pass123!")
            csrf_m3 = login_and_get_csrf(cli_m3, "h7_m3", "Member3Pass123!")

            # 1) Exact 2-user sponsorship handoff attack reproduction via HTTP endpoints:
            # m1 creates HP00; m2 reuses HP_prev and m1 PATCHes to HP_next repeatedly
            r0 = cli_m1.post(
                "/api/v1/challenges",
                json={"title": "HandoffA", "category": "misc", "flag_format_regex": "HP00_[0-9A-F]{4}"},
                headers={"X-CSRF-Token": csrf_m1},
            )
            assert r0.status_code == 201
            cid_a = r0.json()["id"]

            for i in range(1, MAX_ACTIVE_CUSTOM_FLAG_PATTERNS_PER_USER + 1):
                prev_pat = f"HP{i-1:02d}_[0-9A-F]{{4}}"
                next_pat = f"HP{i:02d}_[0-9A-F]{{4}}"
                rb = cli_m2.post(
                    "/api/v1/challenges",
                    json={"title": f"HandoffB_{i}", "category": "misc", "flag_format_regex": prev_pat},
                    headers={"X-CSRF-Token": csrf_m2},
                )
                assert rb.status_code == 201, f"step {i} rb failed: {rb.text}"
                ra = cli_m1.patch(
                    f"/api/v1/challenges/{cid_a}",
                    json={"flag_format_regex": next_pat},
                    headers={"X-CSRF-Token": csrf_m1},
                )
                assert ra.status_code == 200, f"step {i} ra failed: {ra.text}"

            # After 16 iterations, m2 has 16 distinct active patterns and MUST be blocked on HP16!
            assert get_registered_user_pattern_count(m2_id) == MAX_ACTIVE_CUSTOM_FLAG_PATTERNS_PER_USER
            assert get_registered_user_pattern_count(m1_id) == 1
            assert get_registered_custom_flag_pattern_count() == MAX_ACTIVE_CUSTOM_FLAG_PATTERNS_PER_USER + 1

            blocked_reuse = cli_m2.post(
                "/api/v1/challenges",
                json={"title": "HandoffBlocked", "category": "misc", "flag_format_regex": f"HP{MAX_ACTIVE_CUSTOM_FLAG_PATTERNS_PER_USER:02d}_[0-9A-F]{{4}}"},
                headers={"X-CSRF-Token": csrf_m2},
            )
            assert blocked_reuse.status_code == 400
            assert "per-user" in blocked_reuse.text.lower()

            # Same user duplicating a pattern it ALREADY references at 16/16 is permitted
            dup_own = cli_m2.post(
                "/api/v1/challenges",
                json={"title": "HandoffDupOwn", "category": "misc", "flag_format_regex": "HP00_[0-9A-F]{4}"},
                headers={"X-CSRF-Token": csrf_m2},
            )
            assert dup_own.status_code == 201
            assert get_registered_user_pattern_count(m2_id) == MAX_ACTIVE_CUSTOM_FLAG_PATTERNS_PER_USER

            # Third user m3 and admin are NOT starved and can create new challenges freely
            r_m3 = cli_m3.post(
                "/api/v1/challenges",
                json={"title": "M3Free", "category": "misc", "flag_format_regex": "M3FREE_[0-9A-F]{4}"},
                headers={"X-CSRF-Token": csrf_m3},
            )
            r_adm = cli_admin.post(
                "/api/v1/challenges",
                json={"title": "AdmFree", "category": "misc", "flag_format_regex": "ADMFREE_[0-9A-F]{4}"},
                headers={"X-CSRF-Token": csrf_admin},
            )
            assert r_m3.status_code == 201 and r_adm.status_code == 201
            assert get_registered_user_pattern_count(m3_id) == 1

            # 2) Background upload/analysis & job registration preserve Challenge.created_by ownership
            up_r = cli_m3.post(
                f"/api/v1/challenges/{r_m3.json()['id']}/files",
                files={"file": ("bg.bin", b"M3FREE_CAFE", "application/octet-stream")},
                headers={"X-CSRF-Token": csrf_m3},
            )
            assert up_r.status_code == 201
            assert get_registered_user_pattern_count(m3_id) == 1

            # 3) Concurrent PATCH / archive / rollback / deletion + startup reconciliation
            with app.state.session_factory() as db_rb:
                ch_rb = Challenge(
                    title="RbTest",
                    slug=f"rb-{uuid.uuid4().hex[:8]}",
                    category="misc",
                    difficulty="easy",
                    flag_format_regex="RBPAT_[0-9A-F]{4}",
                    created_by=m1_id,
                )
                db_rb.add(ch_rb)
                db_rb.flush()
                reserve_custom_flag_pattern_capacity("r-rb", "RBPAT_[0-9A-F]{4}", owner_id=m1_id, is_admin=False)
                db_rb.info["_flag_regex_reservation_key"] = "r-rb"
                db_rb.rollback()
            assert get_registered_user_pattern_count(m1_id) == 1

            # Concurrent slot-64 race remains strictly bounded by global 64
            rem = MAX_ACTIVE_CUSTOM_FLAG_PATTERNS - 1 - get_registered_custom_flag_pattern_count()
            for idx in range(rem):
                assert (
                    cli_admin.post(
                        "/api/v1/challenges",
                        json={"title": f"H7Fill{idx}", "category": "misc", "flag_format_regex": f"H7F{idx:02d}_[0-9A-F]{{4}}"},
                        headers={"X-CSRF-Token": csrf_admin},
                    ).status_code
                    == 201
                )
            assert get_registered_custom_flag_pattern_count() == MAX_ACTIVE_CUSTOM_FLAG_PATTERNS - 1

            barrier = threading.Barrier(4)
            codes: list[int] = []
            c_lock = threading.Lock()

            def _race(k: int) -> None:
                barrier.wait()
                resp = cli_admin.post(
                    "/api/v1/challenges",
                    json={"title": f"H7Race{k}", "category": "misc", "flag_format_regex": f"H7R{k:02d}_[0-9A-F]{{4}}"},
                    headers={"X-CSRF-Token": csrf_admin},
                )
                with c_lock:
                    codes.append(resp.status_code)

            threads = [threading.Thread(target=_race, args=(k,)) for k in range(4)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            assert codes.count(201) == 1 and codes.count(400) == 3
            assert get_registered_custom_flag_pattern_count() == MAX_ACTIVE_CUSTOM_FLAG_PATTERNS

            # Startup reconciliation restores exact per-user ownership & counts
            clear_custom_flag_regexes()
            with TestClient(app):
                assert get_registered_user_pattern_count(m2_id) == MAX_ACTIVE_CUSTOM_FLAG_PATTERNS_PER_USER
                assert get_registered_user_pattern_count(m1_id) == 1
                assert get_registered_user_pattern_count(m3_id) == 1
                assert get_registered_custom_flag_pattern_count() == MAX_ACTIVE_CUSTOM_FLAG_PATTERNS

        # 4) apply_committed_challenge_regex_ops cleans up reservation_key even on unexpected internal error
        clear_custom_flag_regexes()
        reserve_custom_flag_pattern_capacity("r-cleanup-exc", "EXC_[0-9A-F]{4}", owner_id=m1_id, is_admin=True)
        with pytest.raises(IndexError):
            apply_committed_challenge_regex_ops({"bad-cid": ()}, reservation_key="r-cleanup-exc")
        from app.core.logging import _PENDING_RESERVATIONS

        assert "r-cleanup-exc" not in _PENDING_RESERVATIONS
        _ = execute_persisted_job
    finally:
        clear_custom_flag_regexes()


def test_h7_new_03_email_ioc_candidate_inspection_budget() -> None:
    """H7-NEW-03: Enforce _MAX_EMAIL_AT_CANDIDATES budget and report accurate IOC truncation metadata."""
    import time

    from engines.file_analyzer.analyzer import (
        _MAX_EMAIL_AT_CANDIDATES,
        _extract_emails_bounded,
        extract_strings_and_iocs,
    )

    assert _MAX_EMAIL_AT_CANDIDATES == 10_000

    # 1) Exact candidate boundary (10,000th candidate IS inspected & extracted without cap trigger)
    exact_text = ("x@invalid " * (_MAX_EMAIL_AT_CANDIDATES - 1)) + "ok@example.com"
    items, over, bud, _used, count, capped = _extract_emails_bounded(exact_text)
    assert items == ["ok@example.com"]
    assert count == _MAX_EMAIL_AT_CANDIDATES
    assert capped is False
    assert over == 0 and bud == 0

    # 2) Candidate-budget-plus-one (10,001st '@' triggers cap; late valid address not scanned)
    over_text = ("x@invalid " * _MAX_EMAIL_AT_CANDIDATES) + "late@example.com"
    items2, _over2, _bud2, _used2, count2, capped2 = _extract_emails_bounded(over_text)
    assert items2 == []
    assert count2 == _MAX_EMAIL_AT_CANDIDATES
    assert capped2 is True

    # 3) High-density adversarial payloads via extract_strings_and_iocs
    for payload, expected_emails in (
        (b"@" * 2_000_000, []),
        (b"a@" * 50_000, []),
        (b"a@b.c " * 50_000, []),
        (b"alice@example.com " * 25_000, ["alice@example.com"]),
    ):
        t0 = time.perf_counter()
        res = extract_strings_and_iocs(payload)
        elapsed = time.perf_counter() - t0
        assert elapsed < 2.5
        assert res["iocs"]["emails"] == expected_emails
        meta = res["iocs_meta"]
        assert meta["email_candidates_inspected"] == _MAX_EMAIL_AT_CANDIDATES
        assert meta["email_candidate_cap_reached"] is True
        assert meta["truncated"] is True

    # 4) Normal extraction and oversized accounting remain intact
    normal = b"Contact sec@example.org and ops@corp.io.\n" + (b"a" * 80) + b"@example.com\n"
    res_norm = extract_strings_and_iocs(normal)
    assert res_norm["iocs"]["emails"] == ["sec@example.org", "ops@corp.io"]
    assert res_norm["iocs_meta"]["email_candidate_cap_reached"] is False
    assert res_norm["iocs_meta"]["omitted_oversized_count"] >= 1
    assert res_norm["iocs_meta"]["truncated"] is True


def test_h7_new_04_unsupported_multiworker_and_rq_runtime_warnings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """H7-NEW-04: Warn at startup when unsupported RQ or multi-worker configurations are active."""
    import logging

    from cryptography.fernet import Fernet

    from app.config import (
        JobBackendType,
        RunMode,
        Settings,
        detect_unsupported_runtime_warnings,
    )
    from app.main import create_app

    def _base_settings(*, job_backend: JobBackendType = JobBackendType.INLINE) -> Settings:
        return Settings(
            run_mode=RunMode.TEST,
            debug=False,
            auth_enabled=True,
            allow_host_execution=True,
            secret_key=secrets.token_urlsafe(48),
            encryption_keys=[Fernet.generate_key().decode("ascii")],
            database_url=f"sqlite:///{tmp_path / 'warn_test.db'}",
            job_backend=job_backend,
            storage_dir=tmp_path / "blobs",
            workdir_dir=tmp_path / "work",
            allowed_origins=["http://testserver"],
            cookie_secure=False,
        )

    # Supported baseline single-process Inline mode produces zero unsupported-mode warnings
    supported = _base_settings(job_backend=JobBackendType.INLINE)
    assert (
        detect_unsupported_runtime_warnings(
            supported, argv=["uvicorn", "app.main:get_asgi_app"], environ={"WEB_CONCURRENCY": "1"}
        )
        == []
    )

    # Unsupported RQ backend, WEB_CONCURRENCY > 1, UVICORN_WORKERS > 1, and CLI --workers / -w > 1
    rq_settings = _base_settings(job_backend=JobBackendType.RQ)
    rq_warns = detect_unsupported_runtime_warnings(rq_settings, argv=["uvicorn"], environ={})
    assert len(rq_warns) == 1 and "CTFFORGE_JOB_BACKEND=rq" in rq_warns[0]

    env_warns = detect_unsupported_runtime_warnings(
        supported, argv=["uvicorn"], environ={"WEB_CONCURRENCY": "2"}
    )
    assert len(env_warns) == 1 and "WEB_CONCURRENCY" in env_warns[0]

    cli_warns = detect_unsupported_runtime_warnings(
        supported, argv=["uvicorn", "app.main:get_asgi_app", "--workers", "4"], environ={}
    )
    assert len(cli_warns) == 1 and "--workers" in cli_warns[0]

    cli_short_warns = detect_unsupported_runtime_warnings(
        supported, argv=["/usr/bin/uvicorn", "-w", "3"], environ={}
    )
    assert len(cli_short_warns) == 1 and "--workers" in cli_short_warns[0]

    # End-to-end create_app startup warning check
    monkeypatch.setenv("WEB_CONCURRENCY", "2")
    monkeypatch.setattr("app.jobs.backend.RQJobBackend", lambda _url: object())
    logged: list[str] = []

    class _MemHandler(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            logged.append(record.getMessage())

    logger = logging.getLogger("ctfforge")
    h = _MemHandler()
    logger.addHandler(h)
    try:
        with pytest.warns(RuntimeWarning, match="Unsupported runtime configuration"):
            create_app(rq_settings)
        assert any("CTFFORGE_JOB_BACKEND=rq" in m for m in logged)
        assert any("WEB_CONCURRENCY" in m for m in logged)
    finally:
        logger.removeHandler(h)


def test_h8_new_01_standalone_exiftool_job_sanitization_and_fail_closed(
    app: object,
    member_client: tuple[TestClient, str],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """H8-NEW-01: Sanitize standalone exiftool jobs across JSON, table text, live/replay SSE, previews, and artifacts."""
    import json
    import os
    import shutil
    import sys
    import threading

    from fastapi import FastAPI
    from PIL import PngImagePlugin

    from app.db.models import Challenge, Job, JobArtifact
    from app.jobs.backend import execute_persisted_job
    from app.uploads.storage import resolve_blob_path
    from engines.file_analyzer.analyzer import (
        EXIFTOOL_JSON_WITHHELD_NOTICE,
        EXIFTOOL_LINE_WITHHELD_NOTICE,
        EXIFTOOL_STDERR_WITHHELD_NOTICE,
    )
    from runner.executor import ExecutionResult, execute_argv
    from runner.limits import ResourceLimits

    assert isinstance(app, FastAPI)
    cli, csrf = member_client
    settings = app.state.settings
    hdrs = {"X-CSRF-Token": csrf}

    custom_rx = r"_FMT\{[a-z]+:[a-z]+\}"
    ch_id = cli.post(
        "/api/v1/challenges",
        json={"title": "H8ExifJobSanitize", "category": "stego", "flag_format_regex": custom_rx},
        headers=hdrs,
    ).json()["id"]

    buf = io.BytesIO()
    im = Image.new("RGB", (4, 4))
    info = PngImagePlugin.PngInfo()
    info.add_text("Comment", "safe_comment_ok")
    info.add_text("Author", "alice")
    info.add_text("21F{CANARY_H8_21F_SECRET}", "val_21f")
    info.add_text("_FMT{canaryparta:canarypartb}", "val_fmt")
    info.add_text("CTF{CANARY_H8_CTF_KEY}", "val_ctf")
    im.save(buf, format="PNG", pnginfo=info)

    up = cli.post(
        f"/api/v1/challenges/{ch_id}/files",
        files={"file": ("canary_job.png", buf.getvalue(), "image/png")},
        headers=hdrs,
    )
    assert up.status_code == 201
    file_id = up.json()["id"]

    canaries = ("CANARY_H8_21F_SECRET", "canaryparta", "canarypartb", "CANARY_H8_CTF_KEY")

    def _verify_job_surfaces(job_id_str: str, *, expected_present: tuple[str, ...]) -> None:
        job_obj = cli.get(f"/api/v1/jobs/{job_id_str}").json()
        replay = cli.get(f"/api/v1/jobs/{job_id_str}/stream")
        assert replay.status_code == 200
        with app.state.session_factory() as db:
            row = db.get(Job, uuid.UUID(job_id_str))
            assert row is not None
            arts = db.scalars(
                select(JobArtifact).where(JobArtifact.job_id == uuid.UUID(job_id_str))
            ).all()
            art_texts = [
                resolve_blob_path(settings.storage_dir, a.storage_relpath).read_text(encoding="utf-8")
                for a in arts
            ]
        surfaces = [
            job_obj["stdout_preview"],
            job_obj["stderr_preview"],
            replay.text,
            *art_texts,
        ]
        for surf in surfaces:
            for canary in canaries:
                assert canary not in surf
        combined_out = job_obj["stdout_preview"] + "\n" + replay.text + "\n" + "\n".join(art_texts)
        for token in expected_present:
            assert token in combined_out

    # 1) Real ExifTool execution when binary is installed (both table text & JSON modes)
    if shutil.which("exiftool"):
        j_txt = cli.post(
            f"/api/v1/challenges/{ch_id}/jobs",
            json={"tool_id": "exiftool", "file_id": file_id, "params": {"json_output": False}},
            headers=hdrs,
        ).json()
        assert j_txt["status"] == "succeeded"
        _verify_job_surfaces(
            j_txt["id"],
            expected_present=("FileType", "Comment", "safe_comment_ok", "[REDACTED_METADATA_KEY]"),
        )

        j_json = cli.post(
            f"/api/v1/challenges/{ch_id}/jobs",
            json={"tool_id": "exiftool", "file_id": file_id, "params": {"json_output": True}},
            headers=hdrs,
        ).json()
        assert j_json["status"] == "succeeded"
        _verify_job_surfaces(
            j_json["id"],
            expected_present=("FileType", "Comment", "safe_comment_ok", "[REDACTED_METADATA_KEY]"),
        )

    # 2) Controlled fake ExifTool executable covering live SSE streaming, JSON, table text,
    #    digit/underscore/punctuation-led keys, stderr normalization, and malformed fail-closed cases.
    fake_exif = tmp_path / "fake_exiftool.py"
    fake_exif.write_text(
        "#!/usr/bin/env python3\n"
        "import json, sys\n"
        "mode = sys.argv[1]\n"
        "if mode == 'json_ok':\n"
        "    payload = [{\n"
        "        'SourceFile': './target_artifact',\n"
        "        'FileType': 'PNG',\n"
        "        'ImageWidth': 4,\n"
        "        'Author': 'alice',\n"
        "        'Comment': 'safe_comment_ok',\n"
        "        'Tag21FCANARY_H8_21F_SECRET': 'v1',\n"
        "        'Tag_FMTcanarypartacanarypartb': 'v2',\n"
        "        'CTFCANARY_H8_CTF_KEY': 'v3',\n"
        "        '999DIGIT_CANARY_KEY': 'v4',\n"
        "        '_UNDERSCORE_CANARY_KEY': 'v5',\n"
        "    }]\n"
        "    txt = json.dumps(payload, indent=2) + '\\n'\n"
        "    sys.stdout.write(txt[:80]); sys.stdout.flush()\n"
        "    sys.stdout.write(txt[80:]); sys.stdout.flush()\n"
        "elif mode == 'text_ok':\n"
        "    sys.stdout.write('[File]          FileType                        : PNG\\n')\n"
        "    sys.stdout.write('[PNG]           ImageWidth                      : 4\\n')\n"
        "    sys.stdout.write('[PNG]           Comment                         : safe_comment_ok\\n')\n"
        "    sys.stdout.write('[PNG]           Tag21FCANARY_H8_21F_SECRET      : v1\\n')\n"
        "    sys.stdout.write('[PNG]           Tag_FMTcanarypartacanarypartb   : v2\\n')\n"
        "    sys.stdout.write('[PNG]           CTFCANARY_H8_CTF_KEY            : v3\\n')\n"
        "    sys.stdout.write('[PNG]           _UNDERSCORE_CANARY_KEY          : v4\\n')\n"
        "    sys.stdout.write('AmbiguousLine Tag21FCANARY_H8_21F_SECRET raw\\n')\n"
        "    sys.stderr.write('[minor] Text/EXIF chunk(s) found after PNG IDAT (may be ignored by some readers)\\n')\n"
        "    sys.stderr.write('unlisted warning: custom payload leakage attempt\\n')\n"
        "    sys.stderr.write('bad tag Tag_FMTcanarypartacanarypartb in chunk\\n')\n"
        "elif mode == 'json_bad':\n"
        "    sys.stdout.write('[{\"FileType\": \"PNG\", \"Tag21FCANARY_H8_21F_SECRET\": \"unclosed')\n"
        "sys.stdout.flush(); sys.stderr.flush()\n",
        encoding="utf-8",
    )
    os.chmod(fake_exif, 0o755)

    bus = app.state.job_event_bus
    orig_sub = bus.subscribe
    sub_evs: dict[str, threading.Event] = {}

    def _sig_sub(jid: str) -> object:
        q = orig_sub(jid)
        ev = sub_evs.get(jid)
        if ev is not None:
            ev.set()
        return q

    monkeypatch.setattr(bus, "subscribe", _sig_sub)

    with app.state.session_factory() as db:
        ch_row = db.get(Challenge, uuid.UUID(ch_id))
        assert ch_row is not None
        owner_id = ch_row.created_by

    def _run_fake_exif_job(mode: str, *, json_output: bool) -> tuple[str, str]:
        with app.state.session_factory() as db:
            j = Job(
                challenge_id=uuid.UUID(ch_id),
                file_id=uuid.UUID(file_id),
                created_by=owner_id,
                tool_id="exiftool",
                worker_profile="offline",
                status="queued",
                params_json={"json_output": json_output, "numeric": False},
                equivalent_cli=f"exiftool {'-j' if json_output else '-G -a -s'} ./target_artifact",
                stdout_preview="",
                stderr_preview="",
                is_truncated=False,
            )
            db.add(j)
            db.commit()
            jid = j.id

        jid_str = str(jid)
        sub_evs[jid_str] = threading.Event()
        started = threading.Event()

        def _fake_runner(**kwargs: object) -> ExecutionResult:
            started.set()
            assert sub_evs[jid_str].wait(timeout=3.0)
            res = execute_argv(
                [sys.executable, str(fake_exif), mode],
                cwd=tmp_path,
                limits=ResourceLimits(wall_timeout_seconds=5, cpu_seconds=5, memory_mb=512, fsize_mb=8),
                on_output_chunk=kwargs.get("on_output_chunk"),  # type: ignore[arg-type]
                cancel_check=kwargs.get("cancel_check"),  # type: ignore[arg-type]
            )
            return ExecutionResult(
                status=res.status,
                exit_code=res.exit_code,
                stdout=res.stdout,
                stderr=res.stderr,
                is_truncated=res.is_truncated,
                error_message=res.error_message,
                equivalent_cli="exiftool",
                normalized_params={"json_output": json_output, "numeric": False},
                stdout_truncated=res.stdout_truncated,
                stderr_truncated=res.stderr_truncated,
                terminated_by_signal=res.terminated_by_signal,
                drain_error=res.drain_error,
            )

        monkeypatch.setattr("app.jobs.backend.run_tool_job", _fake_runner)
        t = threading.Thread(
            target=execute_persisted_job,
            args=(jid,),
            kwargs={
                "session_factory": app.state.session_factory,
                "settings": settings,
                "event_bus": bus,
                "cancel_flags": {},
            },
            daemon=True,
        )
        t.start()
        assert started.wait(timeout=3.0)
        live = cli.get(f"/api/v1/jobs/{jid_str}/stream")
        t.join(timeout=5.0)
        assert live.status_code == 200
        return jid_str, live.text

    jid_jok, live_jok = _run_fake_exif_job("json_ok", json_output=True)
    for c in (*canaries, "999DIGIT_CANARY_KEY", "_UNDERSCORE_CANARY_KEY"):
        assert c not in live_jok
    for safe in ("PNG", "alice", "safe_comment_ok", "[REDACTED_METADATA_KEY]"):
        assert safe in live_jok
    _verify_job_surfaces(jid_jok, expected_present=("PNG", "alice", "safe_comment_ok", "[REDACTED_METADATA_KEY]"))

    jid_tok, live_tok = _run_fake_exif_job("text_ok", json_output=False)
    for c in (*canaries, "_UNDERSCORE_CANARY_KEY", "AmbiguousLine", "unlisted warning:"):
        assert c not in live_tok
    assert EXIFTOOL_LINE_WITHHELD_NOTICE in live_tok
    assert EXIFTOOL_STDERR_WITHHELD_NOTICE in live_tok
    assert "[minor] Text/EXIF chunk(s) found after PNG IDAT (may be ignored by some readers)" in live_tok
    _verify_job_surfaces(
        jid_tok,
        expected_present=("PNG", "safe_comment_ok", "[REDACTED_METADATA_KEY]", EXIFTOOL_LINE_WITHHELD_NOTICE),
    )

    jid_jbad, live_jbad = _run_fake_exif_job("json_bad", json_output=True)
    for c in canaries:
        assert c not in live_jbad
    assert EXIFTOOL_JSON_WITHHELD_NOTICE.strip() in live_jbad
    _verify_job_surfaces(jid_jbad, expected_present=(EXIFTOOL_JSON_WITHHELD_NOTICE.strip(),))


def test_h8_new_02_archived_challenge_solve_quota_enforcement_and_reconciliation_guards(
    app: object,
    admin_client: tuple[TestClient, str],
    member_client: tuple[TestClient, str],
) -> None:
    """H8-NEW-02: Block archived->solved quota bypass and enforce atomic/defensive global and per-user caps."""
    import threading

    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from app.core.crypto import hash_password
    from app.core.logging import (
        MAX_ACTIVE_CUSTOM_FLAG_PATTERNS,
        MAX_ACTIVE_CUSTOM_FLAG_PATTERNS_PER_USER,
        apply_committed_challenge_regex_ops,
        clear_custom_flag_regexes,
        get_registered_custom_flag_pattern_count,
        get_registered_user_pattern_count,
        reconcile_custom_flag_regexes,
        reserve_custom_flag_pattern_capacity,
    )
    from app.db.models import Challenge
    from tests.conftest import login_and_get_csrf

    assert isinstance(app, FastAPI)
    cli_admin, csrf_admin = admin_client
    cli_m1, csrf_m1 = member_client
    hdrs_m1 = {"X-CSRF-Token": csrf_m1}
    hdrs_admin = {"X-CSRF-Token": csrf_admin}

    clear_custom_flag_regexes()
    try:
        with app.state.session_factory() as db:
            m1_row = db.scalar(select(User).where(User.username == "member"))
            assert m1_row is not None
            m1_id = m1_row.id
            m2_row = User(
                username="h8_m2",
                email="h8_m2@ctfforge.local",
                password_hash=hash_password("Member2Pass123!"),
                role="member",
                is_active=True,
            )
            db.add(m2_row)
            db.commit()
            db.refresh(m2_row)
            m2_id = m2_row.id

        # 1) Member fills per-user quota (16/16); 17th direct create fails with 400
        m1_ids: list[str] = []
        for i in range(MAX_ACTIVE_CUSTOM_FLAG_PATTERNS_PER_USER):
            r = cli_m1.post(
                "/api/v1/challenges",
                json={"title": f"H8M1_{i}", "category": "misc", "flag_format_regex": f"H8A{i:02d}_[0-9A-F]{{4}}"},
                headers=hdrs_m1,
            )
            assert r.status_code == 201
            m1_ids.append(r.json()["id"])
        assert get_registered_user_pattern_count(m1_id) == 16
        assert get_registered_custom_flag_pattern_count() == 16
        assert (
            cli_m1.post(
                "/api/v1/challenges",
                json={"title": "H8M1_Over", "category": "misc", "flag_format_regex": "H8OVER_[0-9A-F]{4}"},
                headers=hdrs_m1,
            ).status_code
            == 400
        )

        # 2) Archived challenge cannot be marked solved via create_flag or update_flag_status
        c_arch = cli_m1.post(
            "/api/v1/challenges",
            json={"title": "ArchSolveBypass", "category": "misc"},
            headers=hdrs_m1,
        ).json()["id"]
        assert cli_m1.post(f"/api/v1/challenges/{c_arch}/archive", headers=hdrs_m1).status_code == 200
        assert (
            cli_m1.patch(
                f"/api/v1/challenges/{c_arch}",
                json={"flag_format_regex": "H8ARCH_[0-9A-F]{4}"},
                headers=hdrs_m1,
            ).status_code
            == 200
        )
        assert get_registered_user_pattern_count(m1_id) == 16
        assert get_registered_custom_flag_pattern_count() == 16

        bad_solve = cli_m1.post(
            f"/api/v1/challenges/{c_arch}/flags",
            json={"value": "CTF{arch_bypass_1}", "status": "confirmed", "mark_challenge_solved": True},
            headers=hdrs_m1,
        )
        assert bad_solve.status_code == 400
        assert cli_m1.get(f"/api/v1/challenges/{c_arch}").json()["status"] == "archived"
        assert get_registered_user_pattern_count(m1_id) == 16
        assert get_registered_custom_flag_pattern_count() == 16

        # Recording a flag with mark_challenge_solved=False preserves archived status & counts
        cand_ok = cli_m1.post(
            f"/api/v1/challenges/{c_arch}/flags",
            json={"value": "CTF{arch_keep_archived}", "status": "candidate", "mark_challenge_solved": False},
            headers=hdrs_m1,
        )
        assert cand_ok.status_code == 201
        flag_id = cand_ok.json()["id"]
        assert cli_m1.get(f"/api/v1/challenges/{c_arch}").json()["status"] == "archived"
        assert get_registered_user_pattern_count(m1_id) == 16

        # PATCH flag to confirmed with mark_challenge_solved=True while still archived also rejected
        bad_patch_solve = cli_m1.patch(
            f"/api/v1/challenges/{c_arch}/flags/{flag_id}",
            json={"status": "confirmed", "mark_challenge_solved": True},
            headers=hdrs_m1,
        )
        assert bad_patch_solve.status_code == 400
        assert get_registered_user_pattern_count(m1_id) == 16

        # Explicit unarchive fails while m1 is at 16/16 quota
        unarch_full = cli_m1.patch(
            f"/api/v1/challenges/{c_arch}",
            json={"status": "investigating"},
            headers=hdrs_m1,
        )
        assert unarch_full.status_code == 400
        assert cli_m1.get(f"/api/v1/challenges/{c_arch}").json()["status"] == "archived"

        # Archive one active challenge (16 -> 15), explicitly unarchive c_arch (15 -> 16), then solve cleanly
        assert cli_m1.post(f"/api/v1/challenges/{m1_ids[0]}/archive", headers=hdrs_m1).status_code == 200
        assert get_registered_user_pattern_count(m1_id) == 15
        unarch_ok = cli_m1.patch(
            f"/api/v1/challenges/{c_arch}",
            json={"status": "investigating"},
            headers=hdrs_m1,
        )
        assert unarch_ok.status_code == 200
        assert get_registered_user_pattern_count(m1_id) == 16
        solve_ok = cli_m1.patch(
            f"/api/v1/challenges/{c_arch}/flags/{flag_id}",
            json={"status": "confirmed", "mark_challenge_solved": True},
            headers=hdrs_m1,
        )
        assert solve_ok.status_code == 200
        assert cli_m1.get(f"/api/v1/challenges/{c_arch}").json()["status"] == "solved"
        assert get_registered_user_pattern_count(m1_id) == 16

        # 3) Duplicate & collaborative ownership accounting with second member
        with TestClient(app) as cli_m2:
            csrf_m2 = login_and_get_csrf(cli_m2, "h8_m2", "Member2Pass123!")
            r_dup = cli_m2.post(
                "/api/v1/challenges",
                json={"title": "M2DupArch", "category": "misc", "flag_format_regex": "H8ARCH_[0-9A-F]{4}"},
                headers={"X-CSRF-Token": csrf_m2},
            )
            assert r_dup.status_code == 201
            assert get_registered_custom_flag_pattern_count() == 16
            assert get_registered_user_pattern_count(m1_id) == 16
            assert get_registered_user_pattern_count(m2_id) == 1

        # 4) Failed transaction rollback cleanup + global 64-slot concurrent boundary
        with app.state.session_factory() as db_rb:
            ch_rb = Challenge(
                title="H8Rb",
                slug=f"h8rb-{uuid.uuid4().hex[:8]}",
                category="misc",
                difficulty="easy",
                flag_format_regex="H8RB_[0-9A-F]{4}",
                created_by=m2_id,
            )
            db_rb.add(ch_rb)
            db_rb.flush()
            reserve_custom_flag_pattern_capacity("r-h8-rb", "H8RB_[0-9A-F]{4}", owner_id=m2_id, is_admin=False)
            db_rb.info["_flag_regex_reservation_key"] = "r-h8-rb"
            db_rb.rollback()
        from app.core.logging import _PENDING_RESERVATIONS

        assert "r-h8-rb" not in _PENDING_RESERVATIONS
        assert get_registered_user_pattern_count(m2_id) == 1

        rem = MAX_ACTIVE_CUSTOM_FLAG_PATTERNS - 1 - get_registered_custom_flag_pattern_count()
        for idx in range(rem):
            assert (
                cli_admin.post(
                    "/api/v1/challenges",
                    json={"title": f"H8Fill_{idx}", "category": "misc", "flag_format_regex": f"H8F{idx:02d}_[0-9A-F]{{4}}"},
                    headers=hdrs_admin,
                ).status_code
                == 201
            )
        assert get_registered_custom_flag_pattern_count() == 63

        barrier = threading.Barrier(4)
        codes: list[int] = []
        lock = threading.Lock()

        def _race(k: int) -> None:
            barrier.wait()
            resp = cli_admin.post(
                "/api/v1/challenges",
                json={"title": f"H8Race_{k}", "category": "misc", "flag_format_regex": f"H8R{k:02d}_[0-9A-F]{{4}}"},
                headers=hdrs_admin,
            )
            with lock:
                codes.append(resp.status_code)

        threads = [threading.Thread(target=_race, args=(k,)) for k in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert codes.count(201) == 1 and codes.count(400) == 3
        assert get_registered_custom_flag_pattern_count() == 64

        # 5) Defensive guards in apply_committed_challenge_regex_ops & reconcile_custom_flag_regexes
        with pytest.warns(RuntimeWarning, match="Defensive custom flag regex registration skipped"):
            apply_committed_challenge_regex_ops({"unres-65": ("upsert", "H8OVER65_[0-9A-F]{4}", m2_id)})
        assert get_registered_custom_flag_pattern_count() == 64
        assert get_registered_user_pattern_count(m2_id) == 1

        over_rows = [(f"m-{i}", f"H8OV_{i:02d}_[0-9A-F]{{4}}", m1_id, False) for i in range(20)]
        over_rows.extend((f"a-{i}", f"H8AD_{i:02d}_[0-9A-F]{{4}}", "admin-u", True) for i in range(60))
        with pytest.warns(RuntimeWarning, match="startup reconciliation skipped"):
            loaded = reconcile_custom_flag_regexes(over_rows)
        assert loaded == MAX_ACTIVE_CUSTOM_FLAG_PATTERNS
        assert get_registered_custom_flag_pattern_count() == 64
        assert get_registered_user_pattern_count(m1_id) == 16
        assert get_registered_user_pattern_count("admin-u") == 48
    finally:
        clear_custom_flag_regexes()


def test_h8_new_03_lazy_registration_preserves_authoritative_owner_id(
    app: object,
    admin_client: tuple[TestClient, str],
    member_client: tuple[TestClient, str],
) -> None:
    """H8-NEW-03: Lazy registration via get_challenge_or_404 attributes authoritative persisted created_by owner."""
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from app.core.crypto import hash_password
    from app.core.logging import (
        clear_custom_flag_regexes,
        get_registered_challenge_pattern_map_size,
        get_registered_custom_flag_pattern_count,
        get_registered_user_pattern_count,
    )
    from tests.conftest import login_and_get_csrf

    assert isinstance(app, FastAPI)
    cli_admin, _csrf_admin = admin_client
    cli_m1, csrf_m1 = member_client

    clear_custom_flag_regexes()
    try:
        with app.state.session_factory() as db:
            m1_row = db.scalar(select(User).where(User.username == "member"))
            admin_row = db.scalar(select(User).where(User.username == "admin"))
            assert m1_row is not None and admin_row is not None
            m1_id, admin_id = m1_row.id, admin_row.id
            m2_row = User(
                username="h8_lazy_m2",
                email="h8_lazy_m2@ctfforge.local",
                password_hash=hash_password("Member2Pass123!"),
                role="member",
                is_active=True,
            )
            db.add(m2_row)
            db.commit()
            db.refresh(m2_row)
            m2_id = m2_row.id

        ch_m1 = cli_m1.post(
            "/api/v1/challenges",
            json={"title": "LazyM1", "category": "misc", "flag_format_regex": "LAZY01_[0-9A-F]{4}"},
            headers={"X-CSRF-Token": csrf_m1},
        ).json()["id"]

        with TestClient(app) as cli_m2:
            csrf_m2 = login_and_get_csrf(cli_m2, "h8_lazy_m2", "Member2Pass123!")
            ch_m2 = cli_m2.post(
                "/api/v1/challenges",
                json={"title": "LazyM2", "category": "misc", "flag_format_regex": "LAZY01_[0-9A-F]{4}"},
                headers={"X-CSRF-Token": csrf_m2},
            ).json()["id"]

        # Simulate cleared registry and verify lazy GET as member attributes persisted owner without double counting
        clear_custom_flag_regexes()
        assert cli_m1.get(f"/api/v1/challenges/{ch_m1}").status_code == 200
        assert get_registered_custom_flag_pattern_count() == 1
        assert get_registered_user_pattern_count(m1_id) == 1
        for _ in range(3):
            assert cli_m1.get(f"/api/v1/challenges/{ch_m1}").status_code == 200
        assert get_registered_custom_flag_pattern_count() == 1
        assert get_registered_user_pattern_count(m1_id) == 1
        assert get_registered_challenge_pattern_map_size() == 1

        # Simulate cleared registry accessed by admin: MUST attribute to m1_id and m2_id, NEVER admin_id
        clear_custom_flag_regexes()
        assert cli_admin.get(f"/api/v1/challenges/{ch_m1}").status_code == 200
        assert get_registered_custom_flag_pattern_count() == 1
        assert get_registered_user_pattern_count(m1_id) == 1
        assert get_registered_user_pattern_count(admin_id) == 0

        # Shared pattern lazily accessed for m2 counts toward both m1 and m2, while remaining 1 globally
        assert cli_admin.get(f"/api/v1/challenges/{ch_m2}").status_code == 200
        assert get_registered_custom_flag_pattern_count() == 1
        assert get_registered_user_pattern_count(m1_id) == 1
        assert get_registered_user_pattern_count(m2_id) == 1
        assert get_registered_user_pattern_count(admin_id) == 0

        # Archiving primary challenge transfers remaining sponsorship cleanly to m2 without dropping pattern
        assert cli_m1.post(f"/api/v1/challenges/{ch_m1}/archive", headers={"X-CSRF-Token": csrf_m1}).status_code == 200
        assert get_registered_custom_flag_pattern_count() == 1
        assert get_registered_user_pattern_count(m1_id) == 0
        assert get_registered_user_pattern_count(m2_id) == 1
    finally:
        clear_custom_flag_regexes()


def test_h8_new_04_multiworker_cli_module_and_attached_short_flag_detection(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """H8-NEW-04: Detect python -m uvicorn/gunicorn, __main__.py, and -wN worker flags without false positives."""
    import sys

    from cryptography.fernet import Fernet

    from app.config import JobBackendType, RunMode, Settings, detect_unsupported_runtime_warnings
    from app.main import create_app

    base_settings = Settings(
        run_mode=RunMode.TEST,
        debug=False,
        auth_enabled=True,
        allow_host_execution=True,
        secret_key=secrets.token_urlsafe(48),
        encryption_keys=[Fernet.generate_key().decode("ascii")],
        database_url=f"sqlite:///{tmp_path / 'h8_warn.db'}",
        job_backend=JobBackendType.INLINE,
        storage_dir=tmp_path / "blobs",
        workdir_dir=tmp_path / "work",
        allowed_origins=["http://testserver"],
        cookie_secure=False,
    )

    should_warn = (
        ["uvicorn", "app.main:get_asgi_app", "--workers", "4"],
        ["uvicorn", "app.main:get_asgi_app", "--workers=4"],
        ["/usr/bin/uvicorn", "-w", "4"],
        ["/usr/lib/python3/dist-packages/uvicorn/__main__.py", "-w", "4"],
        ["/usr/lib/python3/dist-packages/gunicorn/__main__.py", "-w", "4"],
        ["gunicorn", "-w4", "app.main:get_asgi_app"],
        ["gunicorn", "-w=4", "app.main:get_asgi_app"],
        ["python", "-m", "uvicorn", "app.main:get_asgi_app", "-w", "4"],
        ["python3", "-m", "gunicorn", "-w4", "app.main:get_asgi_app"],
        ["python3", "-X", "dev", "-mgunicorn", "-w", "2", "app.main:get_asgi_app"],
        ["python3", "-u", "-m", "uvicorn", "-w4", "app.main:get_asgi_app"],
    )
    for argv_case in should_warn:
        warns = detect_unsupported_runtime_warnings(base_settings, argv=argv_case, environ={})
        assert len(warns) == 1, f"Expected warning for {argv_case}, got {warns}"

    should_not_warn = (
        ["uvicorn", "app.main:get_asgi_app", "--workers", "1"],
        ["/usr/lib/python3/dist-packages/uvicorn/__main__.py", "-w", "1"],
        ["/usr/lib/python3/dist-packages/gunicorn/__main__.py", "-w", "1"],
        ["gunicorn", "-w1", "app.main:get_asgi_app"],
        ["python3", "-m", "uvicorn", "-w", "1", "app.main:get_asgi_app"],
        ["pytest", "-w", "4", "test_uvicorn.py"],
        ["python", "script.py", "-w4", "gunicorn"],
        ["mytool", "--", "--workers", "4"],
    )
    for argv_case in should_not_warn:
        warns = detect_unsupported_runtime_warnings(base_settings, argv=argv_case, environ={})
        assert warns == [], f"Unexpected false-positive warning for {argv_case}: {warns}"

    monkeypatch.setattr(sys, "argv", ["/usr/lib/python3/dist-packages/gunicorn/__main__.py", "-w4"])
    with pytest.warns(RuntimeWarning, match="Unsupported runtime configuration"):
        create_app(base_settings)


def test_h9_new_01_owner_based_quota_exemption_and_ownerless_fail_closed(
    app: object,
    admin_client: tuple[TestClient, str],
    member_client: tuple[TestClient, str],
) -> None:
    """H9-NEW-01: Quota exemption follows persisted challenge owner role, not acting admin; ownerless fails closed."""
    from fastapi import FastAPI

    from app.core.logging import (
        MAX_ACTIVE_CUSTOM_FLAG_PATTERNS_PER_USER,
        _PENDING_RESERVATIONS,
        apply_committed_challenge_regex_ops,
        clear_custom_flag_regexes,
        get_registered_custom_flag_pattern_count,
        get_registered_user_pattern_count,
        reconcile_custom_flag_regexes,
    )
    from app.db.models import Challenge

    assert isinstance(app, FastAPI)
    cli_admin, csrf_admin = admin_client
    cli_m1, csrf_m1 = member_client
    hdrs_admin = {"X-CSRF-Token": csrf_admin}
    hdrs_m1 = {"X-CSRF-Token": csrf_m1}

    clear_custom_flag_regexes()
    try:
        with app.state.session_factory() as db:
            m1_row = db.scalar(select(User).where(User.username == "member"))
            assert m1_row is not None
            m1_id = m1_row.id

        # 1) Member registers 16 distinct active patterns, archives 1, creates 16th active replacement.
        m1_cids: list[str] = []
        for i in range(MAX_ACTIVE_CUSTOM_FLAG_PATTERNS_PER_USER):
            r = cli_m1.post(
                "/api/v1/challenges",
                json={"title": f"H10M_{i}", "category": "misc", "flag_format_regex": f"H10M{i:02d}_[0-9A-F]{{4}}"},
                headers=hdrs_m1,
            )
            assert r.status_code == 201
            m1_cids.append(r.json()["id"])

        arch_cid = m1_cids[0]
        assert cli_m1.post(f"/api/v1/challenges/{arch_cid}/archive", headers=hdrs_m1).status_code == 200
        assert get_registered_user_pattern_count(m1_id) == 15

        r_rep = cli_m1.post(
            "/api/v1/challenges",
            json={"title": "H10M_16", "category": "misc", "flag_format_regex": "H10M16_[0-9A-F]{4}"},
            headers=hdrs_m1,
        )
        assert r_rep.status_code == 201
        assert get_registered_user_pattern_count(m1_id) == 16

        # 2) Admin attempting to unarchive archived challenge (creating 17th active pattern for member) MUST fail 400
        bad_adm_unarch = cli_admin.patch(
            f"/api/v1/challenges/{arch_cid}",
            json={"status": "investigating"},
            headers=hdrs_admin,
        )
        assert bad_adm_unarch.status_code == 400
        assert cli_admin.get(f"/api/v1/challenges/{arch_cid}").json()["status"] == "archived"
        assert get_registered_user_pattern_count(m1_id) == 16
        assert len(_PENDING_RESERVATIONS) == 0

        # 3) Admin attempting to add a 17th distinct pattern onto a regexless member challenge MUST fail 400
        r_noreg = cli_m1.post(
            "/api/v1/challenges",
            json={"title": "H10NoRegex", "category": "misc"},
            headers=hdrs_m1,
        )
        assert r_noreg.status_code == 201
        noreg_cid = r_noreg.json()["id"]

        bad_adm_add = cli_admin.patch(
            f"/api/v1/challenges/{noreg_cid}",
            json={"flag_format_regex": "H10NEW17_[0-9A-F]{4}"},
            headers=hdrs_admin,
        )
        assert bad_adm_add.status_code == 400
        assert get_registered_user_pattern_count(m1_id) == 16
        assert len(_PENDING_RESERVATIONS) == 0

        # 4) Admin & member edits that do NOT increase member's distinct active patterns succeed cleanly
        assert (
            cli_admin.patch(
                f"/api/v1/challenges/{m1_cids[1]}",
                json={"title": "AdminEditedTitle", "description": "no quota increase"},
                headers=hdrs_admin,
            ).status_code
            == 200
        )
        assert (
            cli_admin.patch(
                f"/api/v1/challenges/{noreg_cid}",
                json={"flag_format_regex": "H10M02_[0-9A-F]{4}"},  # reuse existing pattern
                headers=hdrs_admin,
            ).status_code
            == 200
        )
        assert (
            cli_admin.patch(
                f"/api/v1/challenges/{m1_cids[1]}",  # exclusive 1-for-1 swap keeps count == 16
                json={"flag_format_regex": "H10SWAP_[0-9A-F]{4}"},
                headers=hdrs_admin,
            ).status_code
            == 200
        )
        assert (
            cli_m1.patch(
                f"/api/v1/challenges/{m1_cids[2]}",
                json={"title": "MemberMetaEditAtCap"},
                headers=hdrs_m1,
            ).status_code
            == 200
        )
        assert get_registered_user_pattern_count(m1_id) == 16

        # 5) Startup and worker reconciliation match runtime counts exactly (with zero warnings)
        with app.state.session_factory() as db:
            startup_rows = db.execute(
                select(Challenge.id, Challenge.flag_format_regex, Challenge.created_by, User.role == "admin")
                .outerjoin(User, User.id == Challenge.created_by)
                .where(Challenge.status != "archived", Challenge.flag_format_regex.is_not(None))
                .order_by(Challenge.created_at.asc(), Challenge.id.asc())
            ).all()
        assert reconcile_custom_flag_regexes(startup_rows) == 16
        assert get_registered_user_pattern_count(m1_id) == 16

        # 6) Admin-owned challenges retain documented exemption (>16 up to global 64)
        for j in range(20):
            ra = cli_admin.post(
                "/api/v1/challenges",
                json={"title": f"H10Adm_{j}", "category": "misc", "flag_format_regex": f"H10A{j:02d}_[0-9A-F]{{4}}"},
                headers=hdrs_admin,
            )
            assert ra.status_code == 201
        assert get_registered_custom_flag_pattern_count() == 36
        with app.state.session_factory() as db:
            worker_rows = db.execute(
                select(Challenge.id, Challenge.flag_format_regex, Challenge.created_by, User.role == "admin")
                .outerjoin(User, User.id == Challenge.created_by)
                .where(Challenge.status != "archived", Challenge.flag_format_regex.is_not(None))
                .order_by(Challenge.created_at.asc(), Challenge.id.asc())
            ).all()
        assert reconcile_custom_flag_regexes(worker_rows) == 36
        assert get_registered_user_pattern_count(m1_id) == 16

        # 7) Ownerless challenges (created_by=None) fail closed at 16 and never inherit admin exemption
        clear_custom_flag_regexes()
        ownerless_rows: list[tuple[object, ...]] = [
            (f"ol-{k}", f"H10OL{k:02d}_[0-9A-F]{{4}}", None, None) for k in range(18)
        ]
        with pytest.warns(RuntimeWarning, match="startup reconciliation skipped"):
            assert reconcile_custom_flag_regexes(ownerless_rows) == 16

        clear_custom_flag_regexes()
        orphan_cids: list[uuid.UUID] = []
        with app.state.session_factory() as db:
            for k in range(17):
                st_val = "archived" if k == 16 else "new"
                ch_o = Challenge(
                    title=f"OrphanCap_{k}",
                    slug=f"orphan-cap-{k}-{uuid.uuid4().hex[:6]}",
                    category="misc",
                    difficulty="easy",
                    flag_format_regex=f"ORPH{k:02d}_[0-9A-F]{{4}}",
                    status=st_val,
                    created_by=None,
                )
                db.add(ch_o)
                db.flush()
                orphan_cids.append(ch_o.id)
            db.commit()
        clear_custom_flag_regexes()
        # Reconcile first 16 active ownerless rows, then admin attempts to unarchive 17th ownerless challenge
        with app.state.session_factory() as db:
            cur_rows = db.execute(
                select(Challenge.id, Challenge.flag_format_regex, Challenge.created_by, User.role == "admin")
                .outerjoin(User, User.id == Challenge.created_by)
                .where(Challenge.status != "archived", Challenge.flag_format_regex.is_not(None))
            ).all()
        assert reconcile_custom_flag_regexes(cur_rows) == 36 + 16
        bad_orphan_unarch = cli_admin.patch(
            f"/api/v1/challenges/{orphan_cids[16]}",
            json={"status": "investigating"},
            headers=hdrs_admin,
        )
        assert bad_orphan_unarch.status_code == 400
        assert len(_PENDING_RESERVATIONS) == 0

        # Direct apply_committed_challenge_regex_ops fails closed for 17th ownerless row too
        with pytest.warns(RuntimeWarning, match="Defensive custom flag regex registration skipped"):
            apply_committed_challenge_regex_ops({"ol-direct-17": ("upsert", "ORPH99_[0-9A-F]{4}", None)})
        assert get_registered_custom_flag_pattern_count() == 36 + 16
    finally:
        clear_custom_flag_regexes()


def test_h9_new_02_separate_quota_admission_from_redaction_safety(
    app: object,
    admin_client: tuple[TestClient, str],
    member_client: tuple[TestClient, str],
) -> None:
    """H9-NEW-02: Persisted over-quota rows never bypass quota admission yet still keep logs fail-closed redacted."""
    import logging
    import warnings

    from fastapi import FastAPI

    from app.core.logging import (
        MAX_ACTIVE_CUSTOM_FLAG_PATTERNS,
        MAX_ACTIVE_CUSTOM_FLAG_PATTERNS_PER_USER,
        _DEGRADED_LOG_REDACTION_NOTICE,
        _PENDING_RESERVATIONS,
        JsonFormatter,
        clear_custom_flag_regexes,
        get_legacy_overquota_redaction_count,
        get_registered_custom_flag_pattern_count,
        get_registered_user_pattern_count,
        is_log_redaction_degraded,
        reconcile_custom_flag_regexes,
        scrub_sensitive_data,
    )
    from app.db.models import Challenge

    assert isinstance(app, FastAPI)
    cli_admin, csrf_admin = admin_client
    cli_m1, csrf_m1 = member_client
    hdrs_admin = {"X-CSRF-Token": csrf_admin}
    hdrs_m1 = {"X-CSRF-Token": csrf_m1}
    fmt = JsonFormatter()

    clear_custom_flag_regexes()
    try:
        with app.state.session_factory() as db:
            m1_row = db.scalar(select(User).where(User.username == "member"))
            assert m1_row is not None
            m1_id = m1_row.id

        # 1) Member reaches exact 16/16 quota cleanly
        m1_cids: list[str] = []
        for i in range(MAX_ACTIVE_CUSTOM_FLAG_PATTERNS_PER_USER):
            r = cli_m1.post(
                "/api/v1/challenges",
                json={"title": f"SepM1_{i}", "category": "misc", "flag_format_regex": f"SEPM{i:02d}_[0-9A-F]{{4}}"},
                headers=hdrs_m1,
            )
            assert r.status_code == 201
            m1_cids.append(r.json()["id"])

        # 2) Direct ORM insertion creates invalid persisted legacy over-quota rows (17th & 18th)
        canary_17 = "LEG17_CAFEBABE"
        canary_18 = "LEG18_DEADBEEF"
        with warnings.catch_warnings(record=True) as w_orm:
            warnings.simplefilter("always")
            with app.state.session_factory() as db:
                c17 = Challenge(
                    title="LegacyOver17",
                    slug=f"legacy-over-17-{uuid.uuid4().hex[:6]}",
                    category="misc",
                    difficulty="easy",
                    flag_format_regex="LEG17_[0-9A-F]{8}",
                    status="new",
                    created_by=m1_id,
                )
                c18 = Challenge(
                    title="LegacyOver18",
                    slug=f"legacy-over-18-{uuid.uuid4().hex[:6]}",
                    category="misc",
                    difficulty="easy",
                    flag_format_regex="LEG18_[0-9A-F]{8}",
                    status="new",
                    created_by=m1_id,
                )
                db.add_all([c17, c18])
                db.commit()
                c17_id = c17.id
        # Safe warning emitted without exposing any regex/flag/secret text
        warn_texts = [str(w.message) for w in w_orm]
        assert any("redaction-only fallback" in wt for wt in warn_texts)
        for wt in warn_texts:
            assert "LEG17_" not in wt and "LEG18_" not in wt and canary_17 not in wt

        # Active quota counters remain strictly capped at 16, while legacy redaction covers 2 patterns
        assert get_registered_user_pattern_count(m1_id) == 16
        assert get_registered_custom_flag_pattern_count() == 16
        assert get_legacy_overquota_redaction_count() == 2
        assert is_log_redaction_degraded() is False

        # Actual JsonFormatter & audit scrub_sensitive_data redact both over-quota flag canaries
        for c_val in (canary_17, canary_18):
            rec_out = fmt.format(logging.LogRecord("ctfforge", logging.INFO, "t.py", 1, f"leaked={c_val}", (), None))
            assert c_val not in rec_out and "[REDACTED]" in rec_out
            assert c_val not in str(scrub_sensitive_data({"detail": c_val}))

        # API admission STILL rejects a 19th pattern for mem1 and cleans up pending reservations
        assert (
            cli_m1.post(
                "/api/v1/challenges",
                json={"title": "SepOver19", "category": "misc", "flag_format_regex": "LEG19_[0-9A-F]{8}"},
                headers=hdrs_m1,
            ).status_code
            == 400
        )
        assert len(_PENDING_RESERVATIONS) == 0

        # 3) Startup & worker reconciliation on over-quota persisted DB preserve BOTH 16-quota AND redaction
        with app.state.session_factory() as db:
            db_rows = db.execute(
                select(Challenge.id, Challenge.flag_format_regex, Challenge.created_by, User.role == "admin")
                .outerjoin(User, User.id == Challenge.created_by)
                .where(Challenge.status != "archived", Challenge.flag_format_regex.is_not(None))
                .order_by(Challenge.created_at.asc(), Challenge.id.asc())
            ).all()
        with warnings.catch_warnings(record=True) as w_rec:
            warnings.simplefilter("always")
            loaded = reconcile_custom_flag_regexes(db_rows)
        assert loaded == 16
        assert get_registered_user_pattern_count(m1_id) == 16
        assert get_legacy_overquota_redaction_count() == 2
        assert all("LEG17_" not in str(w.message) and "LEG18_" not in str(w.message) for w in w_rec)
        for c_val in (canary_17, canary_18):
            assert c_val not in fmt.format(logging.LogRecord("ctfforge", logging.INFO, "t.py", 1, c_val, (), None))

        # 4) Lazy GET, lazy file analysis, and lazy job execution on c17 keep quota == 16 AND redact canary_17
        with warnings.catch_warnings(record=True) as w_up:
            warnings.simplefilter("always")
            up_file = cli_m1.post(
                f"/api/v1/challenges/{c17_id}/files",
                files={"file": ("leg17.txt", b"hello legacy overquota file", "text/plain")},
                headers=hdrs_m1,
            )
        assert up_file.status_code == 201
        assert all("LEG17_" not in str(w.message) and canary_17 not in str(w.message) for w in w_up)
        fid_17 = up_file.json()["id"]

        for op_name in ("get", "analyze", "job"):
            with warnings.catch_warnings(record=True) as w_lazy:
                warnings.simplefilter("always")
                reconcile_custom_flag_regexes(db_rows[:16])
                assert get_registered_user_pattern_count(m1_id) == 16
                assert get_legacy_overquota_redaction_count() == 0
                if op_name == "get":
                    assert cli_m1.get(f"/api/v1/challenges/{c17_id}").status_code == 200
                elif op_name == "analyze":
                    assert (
                        cli_m1.post(
                            f"/api/v1/challenges/{c17_id}/files/{fid_17}/analyze",
                            headers=hdrs_m1,
                        ).status_code
                        == 201
                    )
                else:
                    assert (
                        cli_m1.post(
                            f"/api/v1/challenges/{c17_id}/jobs",
                            json={"tool_id": "file", "file_id": fid_17, "params": {}},
                            headers=hdrs_m1,
                        ).status_code
                        == 201
                    )
            assert any("exceeds active owner quota" in str(w.message) for w in w_lazy)
            assert all("LEG17_" not in str(w.message) and canary_17 not in str(w.message) for w in w_lazy)
            assert get_registered_user_pattern_count(m1_id) == 16
            assert get_legacy_overquota_redaction_count() == 1
            log_line = fmt.format(logging.LogRecord("ctfforge", logging.INFO, "t.py", 1, f"lazy {canary_17}", (), None))
            assert canary_17 not in log_line

        # 5) Admin exemption still admits >16 distinct admin patterns cleanly
        for j in range(18):
            assert (
                cli_admin.post(
                    "/api/v1/challenges",
                    json={"title": f"SepAdm_{j}", "category": "misc", "flag_format_regex": f"SEPA{j:02d}_[0-9A-F]{{4}}"},
                    headers=hdrs_admin,
                ).status_code
                == 201
            )
        assert get_registered_custom_flag_pattern_count() == 34

        # 6) Persisted legacy data exceeding global 64 cap engages fail-closed degraded redaction mode!
        over_global_rows = [(f"ga-{k}", f"GADM{k:02d}_[0-9A-F]{{6}}", "admin-u", True) for k in range(66)]
        with warnings.catch_warnings(record=True) as w_deg:
            warnings.simplefilter("always")
            loaded_g = reconcile_custom_flag_regexes(over_global_rows)
        assert loaded_g == MAX_ACTIVE_CUSTOM_FLAG_PATTERNS
        assert is_log_redaction_degraded() is True
        assert any("fail-closed log redaction enabled" in str(w.message) for w in w_deg)
        assert all("GADM64_" not in str(w.message) and "GADM65_" not in str(w.message) for w in w_deg)

        canary_65 = "GADM64_BEEF99"
        canary_66 = "GADM65_CAFE88"
        for hidden_canary in (canary_65, canary_66):
            deg_log = fmt.format(
                logging.LogRecord("ctfforge", logging.INFO, "t.py", 1, f"secret={hidden_canary}", (), None)
            )
            assert hidden_canary not in deg_log
            assert _DEGRADED_LOG_REDACTION_NOTICE in deg_log
            assert hidden_canary not in str(scrub_sensitive_data({"k": hidden_canary}))

        # Restoring DB within <= 64 distinct active patterns clears degraded mode on reconciliation
        assert reconcile_custom_flag_regexes(over_global_rows[:64]) == 64
        assert is_log_redaction_degraded() is False
    finally:
        clear_custom_flag_regexes()


def test_h9_new_03_exiftool_warning_error_and_group_allowlist_hardening(
    app: object,
    member_client: tuple[TestClient, str],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """H9-NEW-03: Route ExifTool Warning/Error values through stderr sanitizer and allowlist text group tokens."""
    import io
    import json
    import shutil
    import struct
    import zlib

    from fastapi import FastAPI
    from PIL import Image

    from app.db.models import AnalysisResult, AnalysisRun, Job, JobArtifact
    from app.uploads.storage import resolve_blob_path
    from engines.file_analyzer.analyzer import (
        EXIFTOOL_LINE_WITHHELD_NOTICE,
        EXIFTOOL_STDERR_WITHHELD_NOTICE,
        analyze_file_blob,
        sanitize_exiftool_stdout,
        sanitize_exiftool_text_line,
    )
    from engines.flags import compile_safe_flag_regex, extract_custom_literal_prefixes

    assert isinstance(app, FastAPI)
    cli, csrf = member_client
    hdrs = {"X-CSRF-Token": csrf}
    settings = app.state.settings

    def _raw_png_with_text(chunks: list[tuple[bytes, bytes]]) -> bytes:
        im = Image.new("RGB", (4, 4), (1, 2, 3))
        buf = io.BytesIO()
        im.save(buf, format="PNG")
        raw = buf.getvalue()
        iend = raw.rfind(b"IEND") - 4
        extra = bytearray()
        for k, v in chunks:
            data = k + b"\x00" + v
            crc = zlib.crc32(b"tEXt" + data) & 0xFFFFFFFF
            extra.extend(struct.pack(">I", len(data)) + b"tEXt" + data + struct.pack(">I", crc))
        return raw[:iend] + bytes(extra) + raw[iend:]

    # 1) Direct unit tests for [Group] allowlist and Warning/Error diagnostic values (text & JSON)
    custom_rx = r"ACME\{[A-Za-z0-9_]+\}"
    comp = compile_safe_flag_regex(custom_rx)
    prefs = extract_custom_literal_prefixes(custom_rx)

    assert (
        sanitize_exiftool_text_line(
            "[CTF_CANARY_GRP] Comment                         : hello\n",
            compiled_custom=comp,
            custom_literal_prefixes=prefs,
        )
        == EXIFTOOL_LINE_WITHHELD_NOTICE + "\n"
    )
    assert (
        sanitize_exiftool_text_line(
            "[UnknownGroup]  FileType                        : PNG\n",
            compiled_custom=comp,
            custom_literal_prefixes=prefs,
        )
        == EXIFTOOL_LINE_WITHHELD_NOTICE + "\n"
    )
    for std_line in (
        "[File]          FileType                        : PNG\n",
        "[PNG]           ImageWidth                      : 4\n",
        "[XMP]           Creator                         : alice\n",
        "[ExifTool]      Warning                         : [minor] Text/EXIF chunk(s) found after PNG IDAT (may be ignored by some readers)\n",
    ):
        san_std = sanitize_exiftool_text_line(std_line, compiled_custom=comp, custom_literal_prefixes=prefs)
        assert san_std != EXIFTOOL_LINE_WITHHELD_NOTICE + "\n"
        assert EXIFTOOL_STDERR_WITHHELD_NOTICE not in san_std

    bad_diag_line = sanitize_exiftool_text_line(
        "[ExifTool]      Warning                         : XMP format error (no closing tag for bad:CTF_CANARY_XMP1)\n",
        compiled_custom=comp,
        custom_literal_prefixes=prefs,
    )
    assert "CTF_CANARY_XMP1" not in bad_diag_line
    assert EXIFTOOL_STDERR_WITHHELD_NOTICE in bad_diag_line

    json_diag_payload = json.dumps(
        [
            {
                "SourceFile": "./target_artifact",
                "FileType": "PNG",
                "Warning": [
                    "[minor] Text/EXIF chunk(s) found after PNG IDAT",
                    "XMP format error (no closing tag for CTF_AUDIT_CANARY_SVG2)",
                ],
                "Error": "Unknown tag ACME_CANARY_JSON_ERR in file",
            }
        ]
    )
    san_json_diag = sanitize_exiftool_stdout(
        json_diag_payload,
        json_output=True,
        compiled_custom=comp,
        custom_literal_prefixes=prefs,
    )
    assert "CTF_AUDIT_CANARY_SVG2" not in san_json_diag
    assert "ACME_CANARY_JSON_ERR" not in san_json_diag
    assert "[minor] Text/EXIF chunk(s) found after PNG IDAT" in san_json_diag
    assert san_json_diag.count(EXIFTOOL_STDERR_WITHHELD_NOTICE) >= 2

    # 2) Adversarial synthetic SVG and PNG/XMP files against File Analyzer AND real standalone ExifTool
    adv_svg = b'<svg xmlns="http://www.w3.org/2000/svg" data-note="CTF{CANARY_H10_BRACED}"><CTF_AUDIT_CANARY_SVG2>hello</wrong_tag></svg>'
    adv_png_xmp = _raw_png_with_text(
        [
            (
                b"XML:com.adobe.xmp",
                b'<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"><rdf:Description xmlns:bad="http://x/"><bad:CTF_CANARY_XMP1>open</bad:other><bad:ACME_CANARY_XMP2>open</rdf:Description></rdf:RDF></x:xmpmeta>',
            ),
            (b"Comment", b"safe_comment_h10 CTF{CANARY_H10_BRACED}"),
        ]
    )
    svg_path = tmp_path / "adv.svg"
    png_path = tmp_path / "adv_xmp.png"
    svg_path.write_bytes(adv_svg)
    png_path.write_bytes(adv_png_xmp)

    canaries = ("CTF_AUDIT_CANARY_SVG2", "CTF_CANARY_XMP1", "ACME_CANARY_XMP2", "CANARY_H10_BRACED", "CTF_CANARY_GRP")

    # Direct analyzer check: metadata & redacted strings entries must leak zero canaries
    for fpath, fname in ((svg_path, "adv.svg"), (png_path, "adv_xmp.png")):
        rep = analyze_file_blob(fpath, fname, flag_regex=custom_rx, workdir_base=tmp_path, run_external_tools=True)
        assert "CANARY_H10_BRACED" not in json.dumps(rep["strings"]["entries"])
        dumped_meta = json.dumps(rep["metadata"])
        for c in canaries:
            assert c not in dumped_meta

    # End-to-end API upload + analysis + standalone ExifTool job (JSON & text) + SSE + artifacts
    ch_id = cli.post(
        "/api/v1/challenges",
        json={"title": "H9New03Exif", "category": "forensics", "flag_format_regex": custom_rx},
        headers=hdrs,
    ).json()["id"]

    if shutil.which("exiftool"):
        for fname, raw_bytes, mime in (
            ("adv.svg", adv_svg, "image/svg+xml"),
            ("adv_xmp.png", adv_png_xmp, "image/png"),
        ):
            up = cli.post(
                f"/api/v1/challenges/{ch_id}/files",
                files={"file": (fname, raw_bytes, mime)},
                headers=hdrs,
            )
            assert up.status_code == 201
            fid = up.json()["id"]

            an_resp = cli.get(f"/api/v1/challenges/{ch_id}/files/{fid}/analysis")
            assert an_resp.status_code == 200
            assert "CANARY_H10_BRACED" not in json.dumps(an_resp.json())
            meta_sec = next(
                r["payload_json"] for r in an_resp.json()["results"] if r["section"] == "metadata"
            )
            for c in canaries:
                assert c not in json.dumps(meta_sec)

            with app.state.session_factory() as db:
                run_row = db.scalar(select(AnalysisRun).where(AnalysisRun.file_id == uuid.UUID(fid)))
                assert run_row is not None
                ar_rows = db.scalars(select(AnalysisResult).where(AnalysisResult.run_id == run_row.id)).all()
                assert "CANARY_H10_BRACED" not in json.dumps([r.payload_json for r in ar_rows])
                meta_db = next(r.payload_json for r in ar_rows if r.section == "metadata")
                for c in canaries:
                    assert c not in json.dumps(meta_db)

            for jm in (False, True):
                jr = cli.post(
                    f"/api/v1/challenges/{ch_id}/jobs",
                    json={"tool_id": "exiftool", "file_id": fid, "params": {"json_output": jm}},
                    headers=hdrs,
                )
                assert jr.status_code == 201
                jid = jr.json()["id"]
                sse_replay = cli.get(f"/api/v1/jobs/{jid}/stream").text
                with app.state.session_factory() as db:
                    j_db = db.get(Job, uuid.UUID(jid))
                    assert j_db is not None
                    arts = db.scalars(select(JobArtifact).where(JobArtifact.job_id == uuid.UUID(jid))).all()
                    art_txt = "\n".join(
                        resolve_blob_path(settings.storage_dir, a.storage_relpath).read_text("utf-8", errors="replace")
                        for a in arts
                    )
                for surf in (jr.json()["stdout_preview"], jr.json()["stderr_preview"], sse_replay, j_db.stdout_preview, art_txt):
                    for c in canaries:
                        assert c not in surf
                combined = jr.json()["stdout_preview"] + sse_replay + art_txt
                assert "FileType" in combined
                if fname == "adv_xmp.png":
                    assert "PNG" in combined
                    assert "safe_comment_h10" in combined


def test_h10_new_01_shared_active_and_legacy_pattern_reference_tracking() -> None:
    """H10-NEW-01: Keep shared active/legacy pattern refs tracked across eviction, reverse order, and full legacy."""
    import logging
    import warnings

    from app.core.logging import (
        MAX_ACTIVE_CUSTOM_FLAG_PATTERNS_PER_USER,
        MAX_LEGACY_OVERQUOTA_REDACT_PATTERNS,
        _CUSTOM_FLAG_PATTERNS,
        _DEGRADED_LOG_REDACTION_NOTICE,
        _LEGACY_CHALLENGE_PATTERNS,
        _LEGACY_OVERQUOTA_PATTERNS,
        _LEGACY_PATTERN_CHALLENGES,
        _PATTERN_CHALLENGES,
        JsonFormatter,
        _snapshot_redaction_state,
        clear_custom_flag_regexes,
        get_legacy_overquota_redaction_count,
        get_registered_custom_flag_pattern_count,
        get_registered_user_pattern_count,
        is_log_redaction_degraded,
        reconcile_custom_flag_regexes,
        register_custom_flag_regex,
        scrub_sensitive_data,
        unregister_custom_flag_regex,
    )

    fmt = JsonFormatter()
    shared_pat = "SHAR_[0-9A-F]{8}"
    shared_canary = "SHAR_DEADBEEF"
    clear_custom_flag_regexes()
    try:
        # Test A: Shared active/legacy pattern survives removal of the active holder without degraded mode
        rows_a: list[tuple[object, ...]] = [
            (f"m1-{i}", f"H11M1_{i:02d}_[0-9A-F]{{4}}", "memA", False)
            for i in range(MAX_ACTIVE_CUSTOM_FLAG_PATTERNS_PER_USER)
        ]
        rows_a.append(("m2-shared", shared_pat, "memB", False))
        rows_a.append(("m1-over", shared_pat, "memA", False))
        with warnings.catch_warnings(record=True) as w_a:
            warnings.simplefilter("always")
            loaded_a = reconcile_custom_flag_regexes(rows_a)
        assert loaded_a == 17
        assert get_registered_user_pattern_count("memA") == 16
        assert get_registered_user_pattern_count("memB") == 1
        assert get_legacy_overquota_redaction_count() == 0
        assert "m1-over" in _LEGACY_PATTERN_CHALLENGES.get(shared_pat, {})
        assert is_log_redaction_degraded() is False
        assert any("skipped 0 over-global-capacity and 1 over-per-user-capacity" in str(w.message) for w in w_a)

        unregister_custom_flag_regex("m2-shared")
        assert get_registered_custom_flag_pattern_count() == 16
        assert get_legacy_overquota_redaction_count() == 1
        assert shared_pat in _LEGACY_OVERQUOTA_PATTERNS
        assert is_log_redaction_degraded() is False
        red_log = fmt.format(logging.LogRecord("ctfforge", logging.INFO, "t.py", 1, f"v={shared_canary}", (), None))
        assert shared_canary not in red_log and "[REDACTED]" in red_log
        assert shared_canary not in str(scrub_sensitive_data({"v": shared_canary}))

        # Test B: Reverse registration order (legacy first, then active) tracks both & avoids double work/slot waste
        clear_custom_flag_regexes()
        for i in range(MAX_ACTIVE_CUSTOM_FLAG_PATTERNS_PER_USER):
            register_custom_flag_regex(
                f"H11REV_{i:02d}_[0-9A-F]{{4}}",
                challenge_id=f"rev-{i}",
                owner_id="memA",
                is_admin=False,
                enforce_limit=True,
            )
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            register_custom_flag_regex(
                shared_pat,
                challenge_id="rev-leg",
                owner_id="memA",
                is_admin=False,
                enforce_limit=False,
            )
        assert get_legacy_overquota_redaction_count() == 1
        assert "rev-leg" in _LEGACY_CHALLENGE_PATTERNS
        # Now active memB registers same shared pattern
        register_custom_flag_regex(
            shared_pat,
            challenge_id="rev-act",
            owner_id="memB",
            is_admin=False,
            enforce_limit=True,
        )
        assert "rev-act" in _PATTERN_CHALLENGES.get(shared_pat, {})
        assert "rev-leg" in _LEGACY_PATTERN_CHALLENGES.get(shared_pat, {})
        assert shared_pat in _CUSTOM_FLAG_PATTERNS
        assert shared_pat not in _LEGACY_OVERQUOTA_PATTERNS
        assert get_legacy_overquota_redaction_count() == 0
        pats_snap, deg_snap = _snapshot_redaction_state()
        assert deg_snap is False
        assert [p.pattern for p in pats_snap].count(shared_pat) == 1

        # Reconciling with legacy row before active row matches exact same invariant
        clear_custom_flag_regexes()
        rows_rev: list[tuple[object, ...]] = [
            (f"r-{i}", f"H11RR_{i:02d}_[0-9A-F]{{4}}", "memA", False)
            for i in range(MAX_ACTIVE_CUSTOM_FLAG_PATTERNS_PER_USER)
        ]
        rows_rev.append(("r-leg-first", shared_pat, "memA", False))
        rows_rev.append(("r-act-second", shared_pat, "memB", False))
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            assert reconcile_custom_flag_regexes(rows_rev) == 17
        assert get_legacy_overquota_redaction_count() == 0
        assert "r-leg-first" in _LEGACY_PATTERN_CHALLENGES.get(shared_pat, {})
        assert "r-act-second" in _PATTERN_CHALLENGES.get(shared_pat, {})
        assert [p.pattern for p in _snapshot_redaction_state()[0]].count(shared_pat) == 1

        # Test C: Multiple active + multiple legacy references removed one by one
        register_custom_flag_regex(
            shared_pat, challenge_id="m3-act", owner_id="memC", is_admin=False, enforce_limit=True
        )
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            register_custom_flag_regex(
                shared_pat, challenge_id="r-leg-second", owner_id="memA", is_admin=False, enforce_limit=False
            )
        for rm_cid in ("r-act-second", "m3-act", "r-leg-first"):
            unregister_custom_flag_regex(rm_cid)
            log_now = fmt.format(logging.LogRecord("ctfforge", logging.INFO, "t.py", 1, shared_canary, (), None))
            assert shared_canary not in log_now and "[REDACTED]" in log_now
        unregister_custom_flag_regex("r-leg-second")
        assert shared_pat not in _CUSTOM_FLAG_PATTERNS
        assert shared_pat not in _LEGACY_OVERQUOTA_PATTERNS
        assert shared_pat not in _LEGACY_PATTERN_CHALLENGES
        assert shared_pat not in _PATTERN_CHALLENGES
        assert is_log_redaction_degraded() is False

        # Test D: Capacity exhaustion when active holder unregisters while all 32 legacy slots are full
        clear_custom_flag_regexes()
        rows_full_leg: list[tuple[object, ...]] = [
            (f"a-{i}", f"H11MA_{i:02d}_[0-9A-F]{{4}}", "memA", False)
            for i in range(MAX_ACTIVE_CUSTOM_FLAG_PATTERNS_PER_USER)
        ]
        for k in range(MAX_LEGACY_OVERQUOTA_REDACT_PATTERNS):
            rows_full_leg.append((f"l-{k}", f"H11LG_{k:02d}_[0-9A-F]{{4}}", "memA", False))
        rows_full_leg.append(("b-act", shared_pat, "memB", False))
        rows_full_leg.append(("a-leg-33", shared_pat, "memA", False))
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            reconcile_custom_flag_regexes(rows_full_leg)
        assert get_legacy_overquota_redaction_count() == MAX_LEGACY_OVERQUOTA_REDACT_PATTERNS
        assert is_log_redaction_degraded() is False

        with pytest.warns(RuntimeWarning, match="fail-closed log redaction engaged"):
            unregister_custom_flag_regex("b-act")
        assert is_log_redaction_degraded() is True
        deg_msg = fmt.format(logging.LogRecord("ctfforge", logging.INFO, "t.py", 1, f"x={shared_canary}", (), None))
        assert shared_canary not in deg_msg
        assert _DEGRADED_LOG_REDACTION_NOTICE in deg_msg
        assert shared_canary not in str(scrub_sensitive_data({"x": shared_canary}))
    finally:
        clear_custom_flag_regexes()


def test_h10_new_02_admin_owner_quota_propagation_on_uploads_and_solves(
    app: object,
    admin_client: tuple[TestClient, str],
    member_client: tuple[TestClient, str],
) -> None:
    """H10-NEW-02: Propagate owner admin role across uploads/solves without bypassing member/ownerless/global caps."""
    import logging
    import warnings

    from fastapi import FastAPI

    from app.core.logging import (
        MAX_ACTIVE_CUSTOM_FLAG_PATTERNS,
        MAX_ACTIVE_CUSTOM_FLAG_PATTERNS_PER_USER,
        JsonFormatter,
        clear_custom_flag_regexes,
        get_legacy_overquota_redaction_count,
        get_registered_custom_flag_pattern_count,
        get_registered_user_pattern_count,
        is_log_redaction_degraded,
    )
    from app.db.models import Challenge

    assert isinstance(app, FastAPI)
    cli_adm, csrf_adm = admin_client
    cli_mem, csrf_mem = member_client
    hdrs_adm = {"X-CSRF-Token": csrf_adm}
    hdrs_mem = {"X-CSRF-Token": csrf_mem}
    fmt = JsonFormatter()

    clear_custom_flag_regexes()
    try:
        with app.state.session_factory() as db:
            mem_row = db.scalar(select(User).where(User.username == "member"))
            adm_row = db.scalar(select(User).where(User.username == "admin"))
            assert mem_row is not None and adm_row is not None
            mem_id, adm_id = mem_row.id, adm_row.id

        # Test A & B: Admin creates 45 distinct active challenges (>16), uploads files, and solves >32 of them
        adm_cids: list[str] = []
        for i in range(45):
            rc = cli_adm.post(
                "/api/v1/challenges",
                json={
                    "title": f"H11Adm_{i}",
                    "category": "misc",
                    "flag_format_regex": f"H11A{i:02d}_[0-9A-F]{{6}}",
                },
                headers=hdrs_adm,
            )
            assert rc.status_code == 201
            adm_cids.append(rc.json()["id"])

        assert get_registered_user_pattern_count(adm_id) == 45
        assert get_registered_custom_flag_pattern_count() == 45
        assert get_legacy_overquota_redaction_count() == 0

        with warnings.catch_warnings(record=True) as w_ops:
            warnings.simplefilter("always")
            # Test A: Upload on challenge #16 (status new -> investigating)
            ru = cli_adm.post(
                f"/api/v1/challenges/{adm_cids[16]}/files",
                files={"file": ("adm_upload.txt", b"normal challenge bytes", "text/plain")},
                headers=hdrs_adm,
            )
            assert ru.status_code == 201

            # Test B: Confirm flags with mark_challenge_solved=True across challenges #16..#44 (29 solves)
            # Also confirm 15 + 29 = 44 > 32 legacy cap would have been breached if demoted!
            for idx in range(10, 45):
                rf = cli_adm.post(
                    f"/api/v1/challenges/{adm_cids[idx]}/flags",
                    json={
                        "value": f"H11A{idx:02d}_CAFE01",
                        "status": "confirmed",
                        "mark_challenge_solved": True,
                    },
                    headers=hdrs_adm,
                )
                assert rf.status_code == 201
                assert cli_adm.get(f"/api/v1/challenges/{adm_cids[idx]}").json()["status"] == "solved"

        assert w_ops == []
        assert get_registered_user_pattern_count(adm_id) == 45
        assert get_registered_custom_flag_pattern_count() == 45
        assert get_legacy_overquota_redaction_count() == 0
        assert is_log_redaction_degraded() is False
        ok_log = fmt.format(logging.LogRecord("ctfforge", logging.INFO, "t.py", 1, "Health OK", (), None))
        assert "Health OK" in ok_log

        # Test C: Member reaches 16/16; admin operating on member challenge preserves 16-pattern member cap
        mem_cids: list[str] = []
        for j in range(MAX_ACTIVE_CUSTOM_FLAG_PATTERNS_PER_USER):
            rm = cli_mem.post(
                "/api/v1/challenges",
                json={
                    "title": f"H11Mem_{j}",
                    "category": "misc",
                    "flag_format_regex": f"H11M{j:02d}_[0-9A-F]{{6}}",
                },
                headers=hdrs_mem,
            )
            assert rm.status_code == 201
            mem_cids.append(rm.json()["id"])

        mem_extra = cli_mem.post(
            "/api/v1/challenges",
            json={"title": "H11Mem_NoRegex", "category": "misc"},
            headers=hdrs_mem,
        ).json()["id"]

        assert (
            cli_adm.post(
                f"/api/v1/challenges/{mem_cids[0]}/flags",
                json={"value": "H11M00_ABCDEF", "status": "confirmed", "mark_challenge_solved": True},
                headers=hdrs_adm,
            ).status_code
            == 201
        )
        assert (
            cli_adm.patch(
                f"/api/v1/challenges/{mem_extra}",
                json={"flag_format_regex": "H11OV17_[0-9A-F]{6}"},
                headers=hdrs_adm,
            ).status_code
            == 400
        )
        assert get_registered_user_pattern_count(mem_id) == 16

        # Test D: Ownerless challenges remain capped at 16 regardless of admin actor
        # 45 (adm) + 16 (mem) = 61 active, so 3 global slots remain; use them then test ownerless at cap
        # First free 14 admin challenges so global cap doesn't mask ownerless 16-cap
        for idx in range(16):
            assert cli_adm.post(f"/api/v1/challenges/{adm_cids[idx]}/archive", headers=hdrs_adm).status_code == 200
        # Now global = 29 (adm) + 16 (mem) = 45
        orphan_cids: list[uuid.UUID] = []
        with app.state.session_factory() as db:
            for k in range(MAX_ACTIVE_CUSTOM_FLAG_PATTERNS_PER_USER + 1):
                ch_o = Challenge(
                    title=f"H11Orph_{k}",
                    slug=f"h11-orph-{k}-{uuid.uuid4().hex[:6]}",
                    category="misc",
                    difficulty="easy",
                    flag_format_regex=f"H11O{k:02d}_[0-9A-F]{{4}}",
                    status="archived" if k == MAX_ACTIVE_CUSTOM_FLAG_PATTERNS_PER_USER else "new",
                    created_by=None,
                )
                db.add(ch_o)
                db.flush()
                orphan_cids.append(ch_o.id)
            db.commit()
        assert (
            cli_adm.patch(
                f"/api/v1/challenges/{orphan_cids[-1]}",
                json={"status": "investigating"},
                headers=hdrs_adm,
            ).status_code
            == 400
        )

        # Test E: Global 64-pattern ceiling remains enforced across admin + member + ownerless
        assert get_registered_custom_flag_pattern_count() == 61
        for k in range(3):
            assert (
                cli_adm.post(
                    "/api/v1/challenges",
                    json={"title": f"H11Fill_{k}", "category": "misc", "flag_format_regex": f"H11F{k:02d}_[0-9A-F]{{4}}"},
                    headers=hdrs_adm,
                ).status_code
                == 201
            )
        assert get_registered_custom_flag_pattern_count() == MAX_ACTIVE_CUSTOM_FLAG_PATTERNS
        assert (
            cli_adm.post(
                "/api/v1/challenges",
                json={"title": "H11Over65", "category": "misc", "flag_format_regex": "H11F65_[0-9A-F]{4}"},
                headers=hdrs_adm,
            ).status_code
            == 400
        )
    finally:
        clear_custom_flag_regexes()


def test_h10_new_03_lazy_registration_idempotent_at_global_capacity(
    app: object,
    admin_client: tuple[TestClient, str],
    member_client: tuple[TestClient, str],
) -> None:
    """H10-NEW-03: Idempotent lazy GET/analysis/job on already-covered legacy challenges never falsely degrade at 64."""
    import logging
    import warnings

    from fastapi import FastAPI

    from app.core.logging import (
        MAX_ACTIVE_CUSTOM_FLAG_PATTERNS,
        MAX_ACTIVE_CUSTOM_FLAG_PATTERNS_PER_USER,
        JsonFormatter,
        clear_custom_flag_regexes,
        get_legacy_overquota_redaction_count,
        get_registered_custom_flag_pattern_count,
        is_log_redaction_degraded,
        reconcile_custom_flag_regexes,
        register_custom_flag_regex,
    )
    from app.db.models import Challenge

    assert isinstance(app, FastAPI)
    cli_adm, csrf_adm = admin_client
    cli_mem, csrf_mem = member_client
    hdrs_adm = {"X-CSRF-Token": csrf_adm}
    hdrs_mem = {"X-CSRF-Token": csrf_mem}
    fmt = JsonFormatter()

    clear_custom_flag_regexes()
    try:
        with app.state.session_factory() as db:
            mem_row = db.scalar(select(User).where(User.username == "member"))
            assert mem_row is not None
            mem_id = mem_row.id

        # Seed 16 member active + 1 persisted over-quota legacy member challenge + 48 admin active = 64 active + 1 legacy
        for i in range(MAX_ACTIVE_CUSTOM_FLAG_PATTERNS_PER_USER):
            assert (
                cli_mem.post(
                    "/api/v1/challenges",
                    json={"title": f"H11L3M_{i}", "category": "misc", "flag_format_regex": f"H11L3M{i:02d}_[0-9A-F]{{4}}"},
                    headers=hdrs_mem,
                ).status_code
                == 201
            )
        legacy_canary = "H11LEGX_CAFEBABE"
        legacy_pat = "H11LEGX_[0-9A-F]{8}"
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with app.state.session_factory() as db:
                leg_ch = Challenge(
                    title="H11LegacyCovered64",
                    slug=f"h11-legacy-cov-{uuid.uuid4().hex[:6]}",
                    category="misc",
                    difficulty="easy",
                    flag_format_regex=legacy_pat,
                    status="new",
                    created_by=mem_id,
                )
                db.add(leg_ch)
                db.commit()
                leg_cid = leg_ch.id

        for j in range(MAX_ACTIVE_CUSTOM_FLAG_PATTERNS - MAX_ACTIVE_CUSTOM_FLAG_PATTERNS_PER_USER):
            assert (
                cli_adm.post(
                    "/api/v1/challenges",
                    json={"title": f"H11L3A_{j}", "category": "misc", "flag_format_regex": f"H11L3A{j:02d}_[0-9A-F]{{4}}"},
                    headers=hdrs_adm,
                ).status_code
                == 201
            )

        with app.state.session_factory() as db:
            rows = db.execute(
                select(Challenge.id, Challenge.flag_format_regex, Challenge.created_by, User.role == "admin")
                .outerjoin(User, User.id == Challenge.created_by)
                .where(Challenge.status != "archived", Challenge.flag_format_regex.is_not(None))
                .order_by(Challenge.created_at.asc(), Challenge.id.asc())
            ).all()

        # Test A: Reconcile -> active=64, legacy=1, degraded=False; repeated lazy call stays degraded=False
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            assert reconcile_custom_flag_regexes(rows) == 64
        assert get_registered_custom_flag_pattern_count() == 64
        assert get_legacy_overquota_redaction_count() == 1
        assert is_log_redaction_degraded() is False

        with warnings.catch_warnings(record=True) as w_idem:
            warnings.simplefilter("always")
            register_custom_flag_regex(
                legacy_pat,
                challenge_id=leg_cid,
                owner_id=mem_id,
                is_admin=False,
                enforce_limit=False,
            )
            register_custom_flag_regex(
                legacy_pat,
                challenge_id=leg_cid,
                owner_id=mem_id,
                is_admin=False,
                enforce_limit=False,
            )
        assert w_idem == []
        assert is_log_redaction_degraded() is False
        assert get_legacy_overquota_redaction_count() == 1
        assert legacy_canary not in fmt.format(logging.LogRecord("ctfforge", logging.INFO, "t.py", 1, legacy_canary, (), None))

        # Test B & C: API lazy GET, file upload + analysis, and persisted job at 64 active + 1 legacy
        with warnings.catch_warnings(record=True) as w_api:
            warnings.simplefilter("always")
            assert cli_mem.get(f"/api/v1/challenges/{leg_cid}").status_code == 200
            up = cli_mem.post(
                f"/api/v1/challenges/{leg_cid}/files",
                files={"file": ("leg64.txt", b"safe sample content", "text/plain")},
                headers=hdrs_mem,
            )
            assert up.status_code == 201
            fid = up.json()["id"]
            assert cli_mem.post(f"/api/v1/challenges/{leg_cid}/files/{fid}/analyze", headers=hdrs_mem).status_code == 201
            assert (
                cli_mem.post(
                    f"/api/v1/challenges/{leg_cid}/jobs",
                    json={"tool_id": "file", "file_id": fid, "params": {}},
                    headers=hdrs_mem,
                ).status_code
                == 201
            )
        assert w_api == []
        assert is_log_redaction_degraded() is False
        assert get_registered_custom_flag_pattern_count() == 64
        assert get_legacy_overquota_redaction_count() == 1

        # Test D: Genuinely new distinct pattern at global 64 is rejected via API (400) & engages degraded if un-covered
        assert (
            cli_adm.post(
                "/api/v1/challenges",
                json={"title": "H11NewOver65", "category": "misc", "flag_format_regex": "H11NEW65_[0-9A-F]{6}"},
                headers=hdrs_adm,
            ).status_code
            == 400
        )
        assert is_log_redaction_degraded() is False

        new_over_canary = "H11NEW65_1234AB"
        with pytest.warns(RuntimeWarning, match="fail-closed log redaction engaged"):
            register_custom_flag_regex(
                "H11NEW65_[0-9A-F]{6}",
                challenge_id="genuinely-new-over65",
                owner_id=mem_id,
                is_admin=False,
                enforce_limit=False,
            )
        assert is_log_redaction_degraded() is True
        assert new_over_canary not in fmt.format(
            logging.LogRecord("ctfforge", logging.INFO, "t.py", 1, new_over_canary, (), None)
        )
    finally:
        clear_custom_flag_regexes()


def test_h10_new_04_exiftool_diagnostic_allowlist_and_recursive_nested_sanitization(
    app: object,
    member_client: tuple[TestClient, str],
    tmp_path: Path,
) -> None:
    """H10-NEW-04: Static allowlist for ExifTool diagnostics, nested Warning/Error recursion, and real PNG zTXt."""
    import io
    import json
    import shutil
    import struct
    import zlib

    from fastapi import FastAPI
    from PIL import Image

    from app.db.models import AnalysisResult, AnalysisRun, Job, JobArtifact
    from app.uploads.storage import resolve_blob_path
    from engines.file_analyzer.analyzer import (
        EXIFTOOL_STDERR_WITHHELD_NOTICE,
        _redact_untrusted_structure,
        analyze_file_blob,
        sanitize_exiftool_stderr,
        sanitize_exiftool_stdout,
        sanitize_exiftool_text_line,
    )
    from engines.flags import compile_safe_flag_regex, extract_custom_literal_prefixes

    assert isinstance(app, FastAPI)
    cli, csrf = member_client
    hdrs = {"X-CSRF-Token": csrf}
    settings = app.state.settings
    comp = compile_safe_flag_regex(r"ACME\{[A-Za-z0-9_]+\}")
    prefs = extract_custom_literal_prefixes(r"ACME\{[A-Za-z0-9_]+\}")

    def _png_with_ztxt_before_idat(keyword: bytes) -> bytes:
        im = Image.new("RGB", (4, 4), (1, 2, 3))
        buf = io.BytesIO()
        im.save(buf, format="PNG")
        raw = buf.getvalue()
        idat = raw.find(b"IDAT") - 4
        zdata = keyword + b"\x00\x00not_valid_zlib_stream"
        crc = zlib.crc32(b"zTXt" + zdata) & 0xFFFFFFFF
        chunk = struct.pack(">I", len(zdata)) + b"zTXt" + zdata + struct.pack(">I", crc)
        return raw[:idat] + chunk + raw[idat:]

    # Test D: Nested dictionaries, lists of dicts, and mixed nested structures under Warning/Error
    nested_payload = [
        {
            "SourceFile": "./target_artifact",
            "FileType": "PNG",
            "Warning": {
                "sub": "XMP format error (no closing tag for SECRET_NESTED_CANARY)",
                "CTF{NESTED_DIAG_KEY}": ["Error inflating SECRET_LISTDICT_CANARY", {"inner": "Invalid HTML data: <SECRET_INNER>"}],
            },
            "Error": [
                "Invalid xref table",
                {"nested_err": "Error inflating CTF{UNCLOSED_NESTED_FLAG"},
                ["deep_item UNTRUSTED_DEEP_CANARY"],
            ],
        }
    ]
    san_nested = sanitize_exiftool_stdout(
        json.dumps(nested_payload),
        json_output=True,
        compiled_custom=comp,
        custom_literal_prefixes=prefs,
    )
    for leaked in (
        "SECRET_NESTED_CANARY",
        "NESTED_DIAG_KEY",
        "SECRET_LISTDICT_CANARY",
        "SECRET_INNER",
        "UNCLOSED_NESTED_FLAG",
        "UNTRUSTED_DEEP_CANARY",
    ):
        assert leaked not in san_nested
    assert "Invalid xref table" in san_nested
    assert EXIFTOOL_STDERR_WITHHELD_NOTICE in san_nested

    # Non-primitive object value inside Warning/Error fails closed
    nonprim = _redact_untrusted_structure([{"Error": object()}], fail_closed_nonstandard_keys=True)
    assert nonprim == [{"Error": EXIFTOOL_STDERR_WITHHELD_NOTICE}]

    # Test E: Exact benign diagnostics pass; modified/suffixed/interpolated diagnostics are withheld
    for benign in (
        "[minor] Text/EXIF chunk(s) found after PNG IDAT (may be ignored by some readers)",
        "Error inflating iCCP",
        "File is empty",
        "Unknown file type",
        "Invalid HTML data",
        "Invalid xref table",
        "File format error",
        "JPEG format error",
        "Warning: Error inflating iCCP - ./target_artifact",
    ):
        assert sanitize_exiftool_stderr(benign, compiled_custom=comp, custom_literal_prefixes=prefs) == benign

    for adversarial_diag in (
        "Error inflating SECRET_UNTRUSTED_META_KEY",
        "Error inflating CTF{UNCLOSED_FLAG_CANARY",
        "Error inflating CTF{SECRET PART1 PART2",
        "Error inflating iCCP EXTRA_SUFFIX_CANARY",
        "Invalid HTML data: <script>CANARY</script>",
        "File format error in chunk SECRET_CHUNK",
        "Unknown phrase mentioning CANARY_UNLISTED",
    ):
        assert (
            sanitize_exiftool_stderr(adversarial_diag, compiled_custom=comp, custom_literal_prefixes=prefs)
            == EXIFTOOL_STDERR_WITHHELD_NOTICE
        )
        tline = sanitize_exiftool_text_line(
            f"[ExifTool]      Warning                         : {adversarial_diag}\n",
            compiled_custom=comp,
            custom_literal_prefixes=prefs,
        )
        assert EXIFTOOL_STDERR_WITHHELD_NOTICE in tline
        for tok in ("SECRET_UNTRUSTED_META_KEY", "UNCLOSED_FLAG_CANARY", "EXTRA_SUFFIX_CANARY", "CANARY"):
            assert tok not in tline

    # Test F: Oversized (>65KB), many-line (>200), and deeply nested (>40) diagnostic inputs
    big_diag = ("A" * 70_000) + "CTF{BIG_DIAG_CANARY}"
    assert sanitize_exiftool_stderr(big_diag) == EXIFTOOL_STDERR_WITHHELD_NOTICE
    many_lines = "".join(f"Error inflating CANARY_LINE_{i}\n" for i in range(250))
    san_many = sanitize_exiftool_stderr(many_lines)
    assert "CANARY_LINE" not in san_many
    assert len(san_many.splitlines()) <= 201

    deep_diag: object = "Error inflating DEEP_CANARY"
    for _ in range(45):
        deep_diag = {"nested": deep_diag}
    san_deep = _redact_untrusted_structure([{"Warning": deep_diag}], fail_closed_nonstandard_keys=True)
    assert "DEEP_CANARY" not in json.dumps(san_deep)
    assert "[metadata truncated at safety limit]" in json.dumps(san_deep)

    # Tests A, B, C & G: Real ExifTool end-to-end across Analyzer, DB, JSON & text jobs, SSE, JobArtifacts
    ztxt_cases = (
        ("ztxt_meta.png", b"SECRET_UNTRUSTED_META_KEY", "SECRET_UNTRUSTED_META_KEY"),
        ("ztxt_unclosed.png", b"CTF{UNCLOSED_FLAG_CANARY", "UNCLOSED_FLAG_CANARY"),
        ("ztxt_spaced.png", b"CTF{SECRET PART1 PART2", "SECRET PART1 PART2"),
    )
    ch_id = cli.post(
        "/api/v1/challenges",
        json={"title": "H10New04ExifZtxt", "category": "forensics", "flag_format_regex": r"ACME\{[A-Za-z0-9_]+\}"},
        headers=hdrs,
    ).json()["id"]

    for fname, kw_bytes, leak_sub in ztxt_cases:
        png_bytes = _png_with_ztxt_before_idat(kw_bytes)
        fpath = tmp_path / fname
        fpath.write_bytes(png_bytes)

        rep = analyze_file_blob(fpath, fname, flag_regex=r"ACME\{[A-Za-z0-9_]+\}", workdir_base=tmp_path, run_external_tools=True)
        if shutil.which("exiftool"):
            exif_meta = rep["metadata"]["exiftool"]
            assert isinstance(exif_meta, list) and exif_meta
            assert exif_meta[0].get("Warning") == EXIFTOOL_STDERR_WITHHELD_NOTICE
            assert leak_sub not in json.dumps(exif_meta)
            assert kw_bytes.decode("ascii") not in json.dumps(exif_meta)

        if shutil.which("exiftool"):
            up = cli.post(
                f"/api/v1/challenges/{ch_id}/files",
                files={"file": (fname, png_bytes, "image/png")},
                headers=hdrs,
            )
            assert up.status_code == 201
            fid = up.json()["id"]

            an = cli.get(f"/api/v1/challenges/{ch_id}/files/{fid}/analysis").json()
            meta_api = next(r["payload_json"] for r in an["results"] if r["section"] == "metadata")
            assert meta_api["exiftool"][0].get("Warning") == EXIFTOOL_STDERR_WITHHELD_NOTICE
            assert leak_sub not in json.dumps(meta_api["exiftool"])
            assert kw_bytes.decode("ascii") not in json.dumps(meta_api["exiftool"])

            with app.state.session_factory() as db:
                run_row = db.scalar(select(AnalysisRun).where(AnalysisRun.file_id == uuid.UUID(fid)))
                assert run_row is not None
                meta_db = next(
                    r.payload_json
                    for r in db.scalars(select(AnalysisResult).where(AnalysisResult.run_id == run_row.id)).all()
                    if r.section == "metadata"
                )
                assert meta_db["exiftool"][0].get("Warning") == EXIFTOOL_STDERR_WITHHELD_NOTICE
                assert leak_sub not in json.dumps(meta_db["exiftool"])
                assert kw_bytes.decode("ascii") not in json.dumps(meta_db["exiftool"])

            for jm in (False, True):
                jr = cli.post(
                    f"/api/v1/challenges/{ch_id}/jobs",
                    json={"tool_id": "exiftool", "file_id": fid, "params": {"json_output": jm}},
                    headers=hdrs,
                )
                assert jr.status_code == 201
                j_json = jr.json()
                jid = j_json["id"]
                sse_replay = cli.get(f"/api/v1/jobs/{jid}/stream").text
                with app.state.session_factory() as db:
                    j_db = db.get(Job, uuid.UUID(jid))
                    assert j_db is not None
                    arts = db.scalars(select(JobArtifact).where(JobArtifact.job_id == uuid.UUID(jid))).all()
                    art_txt = "\n".join(
                        resolve_blob_path(settings.storage_dir, a.storage_relpath).read_text("utf-8", errors="replace")
                        for a in arts
                    )
                for surf in (
                    j_json["stdout_preview"],
                    j_json["stderr_preview"],
                    sse_replay,
                    j_db.stdout_preview,
                    j_db.stderr_preview,
                    art_txt,
                ):
                    assert leak_sub not in surf
                    assert kw_bytes.decode("ascii") not in surf
                combined = j_json["stdout_preview"] + sse_replay + art_txt
                assert "FileType" in combined and "PNG" in combined
                assert EXIFTOOL_STDERR_WITHHELD_NOTICE in combined



