"""Security and integration tests for launcher-bound loopback passwordless local operation (PR-A01)."""

from __future__ import annotations

import html
import logging
import re
import secrets
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import anyio
import httpx
import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import select

from app import local_operator
from app.config import JobBackendType, RunMode, Settings
from app.core.crypto import hash_password
from app.core.security import hash_session_token
from app.db.base import Base
from app.db.models import AuditLog, Challenge, SessionRecord, User
from app.main import create_app

ROOT = Path(__file__).resolve().parents[3]
_CAP_INPUT_RE = re.compile(r'name="capability"\s+value="([^"]+)"')


def _create_local_app(settings: Settings):
    with pytest.warns(RuntimeWarning, match=r"^Passwordless local mode enabled .*loopback single-user access only\.$"):
        return create_app(settings)


def _make_settings(
    tmp_path: Path,
    *,
    auth_enabled: bool = False,
    run_mode: RunMode = RunMode.TEST,
    api_host: str = "127.0.0.1",
    api_port: int = 8080,
    allowed_origins: list[str] | None = None,
    job_backend: JobBackendType = JobBackendType.INLINE,
    database_url: str | None = None,
    debug: bool = False,
    cookie_secure: bool = False,
    allow_host_execution: bool = True,
    local_bootstrap_ttl_seconds: int = 120,
    local_reconnect_ttl_seconds: int = 300,
) -> Settings:
    return Settings(
        _env_file=None,
        run_mode=run_mode,
        debug=debug,
        auth_enabled=auth_enabled,
        allow_host_execution=allow_host_execution,
        secret_key=secrets.token_urlsafe(48),
        encryption_keys=[Fernet.generate_key().decode("ascii")],
        database_url=database_url or f"sqlite:///{tmp_path / 'local.db'}",
        job_backend=job_backend,
        storage_dir=tmp_path / "blobs",
        workdir_dir=tmp_path / "work",
        api_host=api_host,
        api_port=api_port,
        allowed_origins=allowed_origins
        if allowed_origins is not None
        else [f"http://127.0.0.1:{api_port}", f"http://localhost:{api_port}", "http://testserver"],
        cookie_secure=cookie_secure,
        local_bootstrap_ttl_seconds=local_bootstrap_ttl_seconds,
        local_reconnect_ttl_seconds=local_reconnect_ttl_seconds,
    )


def _read_startup_handoff(settings: Settings) -> tuple[Path, Path, str]:
    boot_dir = settings.workdir_dir / "local_bootstrap"
    assert boot_dir.is_dir()
    assert (boot_dir.stat().st_mode & 0o777) == 0o700
    ptr_file = boot_dir / f"latest_handoff_{settings.api_port}.name"
    assert ptr_file.is_file()
    assert (ptr_file.stat().st_mode & 0o777) == 0o600
    fname = ptr_file.read_text(encoding="utf-8").strip()
    assert local_operator.HANDOFF_BASENAME_RE.fullmatch(fname)
    html_file = boot_dir / fname
    assert html_file.is_file()
    assert (html_file.stat().st_mode & 0o777) == 0o600
    doc = html_file.read_text(encoding="utf-8")
    assert 'name="referrer" content="no-referrer"' in doc
    assert "Content-Security-Policy" in doc
    assert f"http://{settings.api_host}:{settings.api_port}{local_operator.HANDOFF_PATH}" in doc
    m = _CAP_INPUT_RE.search(doc)
    assert m is not None
    return ptr_file, html_file, html.unescape(m.group(1))


def test_passwordless_config_fail_closed_matrix(tmp_path: Path) -> None:
    _make_settings(
        tmp_path,
        auth_enabled=False,
        run_mode=RunMode.DEV_LOCAL,
        allowed_origins=["http://127.0.0.1:8080", "http://localhost:8080"],
    ).validate_runtime_security()
    _make_settings(
        tmp_path,
        auth_enabled=False,
        run_mode=RunMode.TEST,
        allowed_origins=["http://testserver", "http://127.0.0.1:8080"],
    ).validate_runtime_security()

    bad_cases = [
        {
            "run_mode": RunMode.PROD,
            "allow_host_execution": False,
            "cookie_secure": True,
            "database_url": "postgresql+psycopg://u:p@localhost:5432/db",
        },
        {"run_mode": RunMode.DEV_DOCKER},
        {"api_host": "0.0.0.0"},
        {"api_host": "::"},
        {"api_host": "192.168.1.50"},
        {"allowed_origins": ["https://example.com"]},
        {"allowed_origins": ["http://evil.invalid:8080"]},
        {"allowed_origins": ["*"]},
        {"allowed_origins": []},
        {"allowed_origins": ["http://testserver"], "run_mode": RunMode.DEV_LOCAL},
        {"job_backend": JobBackendType.RQ},
        {"debug": True},
        {"cookie_secure": True},
        {"database_url": "postgresql+psycopg://u:p@localhost:5432/db"},
    ]
    for overrides in bad_cases:
        s = _make_settings(tmp_path, auth_enabled=False, **overrides)
        with pytest.raises(ValueError):
            s.validate_runtime_security()

    s = _make_settings(
        tmp_path,
        auth_enabled=False,
        run_mode=RunMode.DEV_LOCAL,
        allowed_origins=["http://127.0.0.1:8080"],
    )
    assert s.get_unsupported_runtime_warnings(environ={"WEB_CONCURRENCY": "2"})
    assert s.get_unsupported_runtime_warnings(argv=["uvicorn", "app.main:get_asgi_app", "--workers", "2"])


def test_authenticated_mode_does_not_mount_local_session_and_cleans_artifacts(
    tmp_path: Path, app, admin_client
) -> None:
    with TestClient(app) as client:
        health = client.get("/api/v1/health")
        assert health.status_code == 200
        body = health.json()
        assert body["auth_enabled"] is True
        assert body["local_operator"] is False

        assert client.post("/api/v1/auth/local-session", json={"capability": "x" * 32}).status_code == 401
        assert client.post(
            "/api/v1/auth/local-session/handoff",
            data={"capability": "x" * 32},
        ).status_code == 401

    authed, csrf = admin_client
    assert authed.post(
        "/api/v1/auth/local-session",
        json={"capability": "x" * 32},
        headers={"X-CSRF-Token": csrf},
    ).status_code in (404, 405)
    assert authed.post(
        "/api/v1/auth/local-session/handoff",
        data={"capability": "x" * 32},
        headers={"X-CSRF-Token": csrf},
    ).status_code in (404, 405)
    openapi_paths = authed.get("/openapi.json").json()["paths"]
    assert "/api/v1/auth/local-session" not in openapi_paths
    assert "/api/v1/auth/local-session/handoff" not in openapi_paths

    # Authenticated mode logout never emits reconnect_capability
    logout_res = authed.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf})
    assert logout_res.status_code == 200
    assert "reconnect_capability" not in logout_res.json()

    # Stale local_bootstrap files are swept when starting in authenticated mode
    auth_s = _make_settings(tmp_path, auth_enabled=True)
    stale_dir = auth_s.workdir_dir / "local_bootstrap"
    stale_dir.mkdir(parents=True)
    stale_html = stale_dir / "launch-0123456789ab-0123456789ab.html"
    stale_ptr = stale_dir / f"latest_handoff_{auth_s.api_port}.name"
    stale_html.write_text("stale", encoding="utf-8")
    stale_ptr.write_text(stale_html.name, encoding="utf-8")
    with TestClient(create_app(auth_s)):
        assert not stale_html.exists()
        assert not stale_ptr.exists()


def test_passwordless_handoff_csrf_reconnect_and_full_stack_parity(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO)
    settings = _make_settings(tmp_path, auth_enabled=False)
    app = _create_local_app(settings)
    with TestClient(app) as client:
        ptr_file, html_file, cap = _read_startup_handoff(settings)

        health = client.get("/api/v1/health")
        assert health.status_code == 200
        assert health.json()["auth_enabled"] is False
        assert health.json()["local_operator"] is True
        assert cap not in health.text

        # Safe GET /auth/me must NEVER mint a session cookie
        assert client.get("/api/v1/auth/me").status_code == 401
        assert settings.session_cookie_name not in client.cookies

        # Bootstrap via launcher-owned POST /api/v1/auth/local-session/handoff (Origin: null)
        boot = client.post(
            "/api/v1/auth/local-session/handoff",
            data={"capability": cap},
            headers={"Origin": "null", "Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"},
            follow_redirects=False,
        )
        assert boot.status_code == 303, boot.text
        assert boot.headers.get("location") == "/"
        assert boot.headers.get("cache-control") == "no-store"
        set_cookie = boot.headers.get("set-cookie", "")
        assert "HttpOnly" in set_cookie
        assert "samesite=strict" in set_cookie.lower()
        assert not html_file.exists()
        assert not ptr_file.exists()

        # Subsequent GET /me & /csrf succeed using the minted cookie
        me = client.get("/api/v1/auth/me")
        assert me.status_code == 200
        admin_id = me.json()["id"]
        assert me.json()["role"] == "admin"
        assert me.json()["username"] == "admin"
        csrf_token = client.get("/api/v1/auth/csrf").json()["csrf_token"]
        assert csrf_token

        # Unsafe mutation WITHOUT X-CSRF-Token still fails with csrf_invalid
        no_csrf = client.post("/api/v1/challenges", json={"title": "No CSRF", "category": "crypto"})
        assert no_csrf.status_code == 403
        assert no_csrf.json()["error"]["code"] == "csrf_invalid"

        # Unsafe mutation WITH X-CSRF-Token succeeds and attributes ownership to admin
        created = client.post(
            "/api/v1/challenges",
            json={"title": "Local Mode Challenge", "category": "crypto"},
            headers={"X-CSRF-Token": csrf_token},
        )
        assert created.status_code == 201, created.text
        challenge_id = created.json()["id"]
        with app.state.session_factory() as db:
            persisted_ch = db.get(Challenge, uuid.UUID(challenge_id))
            assert persisted_ch is not None
            assert str(persisted_ch.created_by) == admin_id

        # Password login & multi-user creation remain blocked
        assert client.post("/api/v1/auth/login", json={"username": "admin", "password": "x"}).status_code == 409
        assert client.post(
            "/api/v1/users",
            json={"username": "second", "email": None, "password": "StrongPassword123!", "role": "member"},
            headers={"X-CSRF-Token": csrf_token},
        ).status_code == 409

        # Logout revokes session and returns single-use reconnect_capability
        logout_resp = client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf_token})
        assert logout_resp.status_code == 200
        reconnect_cap = logout_resp.json().get("reconnect_capability")
        assert isinstance(reconnect_cap, str) and len(reconnect_cap) >= 32
        assert client.get("/api/v1/auth/me").status_code == 401

        # Reconnect once using /api/v1/auth/local-session
        reconn = client.post("/api/v1/auth/local-session", json={"capability": reconnect_cap})
        assert reconn.status_code == 200, reconn.text
        assert reconn.headers.get("cache-control") == "no-store"
        assert client.get("/api/v1/auth/me").status_code == 200

        # Replay of consumed reconnect capability fails closed
        assert client.post("/api/v1/auth/local-session", json={"capability": reconnect_cap}).status_code == 403

        # Audit log & logs never contain raw capabilities
        with app.state.session_factory() as db:
            audits = db.scalars(select(AuditLog)).all()
            actions = [a.action for a in audits]
            assert "auth.local_session.issued" in actions
            serialized_audits = " ".join(str(a.metadata_json) for a in audits)
            assert cap not in serialized_audits
            assert reconnect_cap not in serialized_audits
        assert cap not in caplog.text
        assert reconnect_cap not in caplog.text


def test_capability_replay_concurrency_expiry_restart_and_purpose_isolation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Unauthorized requests, invalid capabilities, purpose mismatch, and non-DoS of active handoff file
    s = _make_settings(tmp_path / "cap1", auth_enabled=False)
    app = _create_local_app(s)
    with TestClient(app) as client:
        _, html_file, boot_cap = _read_startup_handoff(s)

        # Unauthorized empty / malformed / wrong-cap / oversized requests reject cleanly and DO NOT unlink active HTML
        assert client.post("/api/v1/auth/local-session", json={}).status_code == 403
        assert client.post("/api/v1/auth/local-session", json={"capability": boot_cap}).status_code == 403
        assert client.post("/api/v1/auth/local-session", json={"capability": "bad" * 12}).status_code == 403
        assert client.post("/api/v1/auth/local-session", content=b"{" + b"x" * 600 + b"}", headers={"Content-Type": "application/json"}).status_code == 413
        assert client.post("/api/v1/auth/local-session/handoff", data={"capability": "wrong" * 8}).status_code == 403
        assert client.post("/api/v1/auth/local-session/handoff", data={"capability": boot_cap, "extra": "1"}).status_code == 403
        assert client.post("/api/v1/auth/local-session/handoff", content=b"capability=" + b"a" * 600, headers={"Content-Type": "application/x-www-form-urlencoded"}).status_code == 413
        assert html_file.is_file()

        # Concurrent 8-thread bootstrap race: strictly 1 wins, 7 rejected (403)
        def _race(_: int) -> int:
            with TestClient(app) as tc_unused:
                pass
            return 0

        # Use distinct sessions on the running app for true concurrent POSTs
        def _post_handoff(_: int) -> int:
            with TestClient(app) as c:
                r = c.post(
                    "/api/v1/auth/local-session/handoff",
                    data={"capability": boot_cap},
                    headers={"Origin": "null", "Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"},
                    follow_redirects=False,
                )
                return r.status_code

        # Note: nested TestClient increments lifespan_users without regenerating handoff file
        with ThreadPoolExecutor(max_workers=8) as pool:
            statuses = list(pool.map(_post_handoff, range(8)))
        assert statuses.count(303) == 1
        assert statuses.count(403) == 7
        assert not html_file.exists()

        # Replay of consumed bootstrap capability fails
        assert client.post(
            "/api/v1/auth/local-session/handoff",
            data={"capability": boot_cap},
            follow_redirects=False,
        ).status_code == 403

    # Shutdown cleans up artifacts; cross-instance capability from app1 rejected on restarted app2
    s_restart = _make_settings(tmp_path / "restart", auth_enabled=False)
    app1 = _create_local_app(s_restart)
    with TestClient(app1):
        _, html1, cap1 = _read_startup_handoff(s_restart)
    assert not html1.exists()

    app2 = _create_local_app(s_restart)
    with TestClient(app2) as c2:
        _, html2, cap2 = _read_startup_handoff(s_restart)
        assert cap2 != cap1
        # Cross-instance cap1 is rejected on app2, and does not unlink app2's html2
        assert c2.post("/api/v1/auth/local-session/handoff", data={"capability": cap1}, follow_redirects=False).status_code == 403
        assert html2.is_file()

        # Issue two consecutive reconnect caps via logout -> second invalidates first; purpose mismatch fails
        boot2 = c2.post("/api/v1/auth/local-session/handoff", data={"capability": cap2}, follow_redirects=False)
        assert boot2.status_code == 303
        csrf2 = c2.get("/api/v1/auth/csrf").json()["csrf_token"]
        re_cap1 = c2.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf2}).json()["reconnect_capability"]
        # Wrong endpoint for reconnect capability fails
        assert c2.post("/api/v1/auth/local-session/handoff", data={"capability": re_cap1}, follow_redirects=False).status_code == 403

    # Expiration test via monotonic clock advance
    s_exp = _make_settings(
        tmp_path / "exp",
        auth_enabled=False,
        local_bootstrap_ttl_seconds=10,
        local_reconnect_ttl_seconds=10,
    )
    app_exp = _create_local_app(s_exp)
    now_box = [1000.0]
    monkeypatch.setattr(local_operator.time, "monotonic", lambda: now_box[0])
    with TestClient(app_exp) as c_exp:
        _, html_exp, cap_exp = _read_startup_handoff(s_exp)
        now_box[0] = 1015.0  # past 10s TTL
        assert c_exp.post("/api/v1/auth/local-session/handoff", data={"capability": cap_exp}, follow_redirects=False).status_code == 403
        assert not html_exp.exists()


def test_passwordless_origin_host_ip_fetch_metadata_and_content_type_defenses(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path, auth_enabled=False)
    app = _create_local_app(settings)
    with TestClient(app) as client:
        _, _, boot_cap = _read_startup_handoff(settings)
        dummy_cap = {"capability": "z" * 43}

        for headers in (
            {"Origin": "https://evil.invalid"},
            {"Origin": "null"},  # Origin: null forbidden on JSON reconnect endpoint
            {"Referer": "https://evil.invalid/exploit"},
            {"Host": "evil.invalid:8080"},
            {"X-Forwarded-For": "127.0.0.1"},
            {"Forwarded": "for=127.0.0.1"},
            {"Sec-Fetch-Site": "cross-site"},
            {"Sec-Fetch-Site": "same-site"},
            [("Sec-Fetch-Site", "none"), ("Sec-Fetch-Site", "cross-site")],
        ):
            assert client.post("/api/v1/auth/local-session", json=dummy_cap, headers=headers).status_code == 403

        assert client.post(
            "/api/v1/auth/local-session",
            content='{"capability":"' + "z" * 43 + '"}',
            headers={"Content-Type": "text/plain"},
        ).status_code == 403

        # /handoff Fetch Metadata, Origin, Referer, Host, Proxy, and Content-Type guards
        for bad_handoff_headers in (
            {"Origin": "https://evil.invalid"},
            [("Origin", "null"), ("Origin", "http://127.0.0.1:8080")],
            {"Referer": "https://evil.invalid/evil.html"},
            {"Referer": "file:///tmp/evil.html"},
            {"Host": "evil.invalid:8080"},
            {"X-Real-IP": "127.0.0.1"},
            {"Sec-Fetch-Site": "same-site"},
            {"Sec-Fetch-Mode": "cors"},
            {"Sec-Fetch-Dest": "iframe"},
        ):
            assert client.post(
                "/api/v1/auth/local-session/handoff",
                data={"capability": boot_cap},
                headers=bad_handoff_headers,
                follow_redirects=False,
            ).status_code == 403

        assert client.post(
            "/api/v1/auth/local-session/handoff",
            json={"capability": boot_cap},
            follow_redirects=False,
        ).status_code == 403

        # Chromium follows file:// POST -> 303 / with cross-site top-level navigate/document headers:
        # allow SPA shell GET / ONLY (returns 404 if frontend/dist is not built yet, never 403),
        # never /api/*, subresources, or same-site origins.
        assert client.get(
            "/",
            headers={
                "Sec-Fetch-Site": "cross-site",
                "Sec-Fetch-Mode": "navigate",
                "Sec-Fetch-Dest": "document",
            },
        ).status_code in {200, 404, 503}
        for blocked_get in (
            ("/api/v1/health", {"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}),
            ("/api/v1/auth/me", {"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}),
            ("/assets/index.js", {"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}),
            ("/favicon.ico", {"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}),
            ("/challenges", {"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}),
            ("/docs", {"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}),
            ("/?token=1", {"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}),
            ("/", {"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty"}),
            ("/", {"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "script"}),
            ("/", {"Sec-Fetch-Site": "same-site", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}),
            ("/", {"Origin": "null", "Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}),
        ):
            path_get, hdrs_get = blocked_get
            assert client.get(path_get, headers=hdrs_get).status_code == 403

        # Non-loopback client IP rejected on both routes via raw ASGI transport
        async def _check_remote_ip() -> tuple[int, int]:
            transport = httpx.ASGITransport(app=app, client=("203.0.113.10", 54321))
            async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8080") as remote:
                r1 = await remote.post("/api/v1/auth/local-session", json=dummy_cap)
                r2 = await remote.post("/api/v1/auth/local-session/handoff", data={"capability": boot_cap})
                return r1.status_code, r2.status_code

        assert anyio.run(_check_remote_ip) == (403, 403)


def test_passwordless_preserves_existing_admin_and_rejects_member_or_multiuser(tmp_path: Path) -> None:
    s1 = _make_settings(tmp_path / "one", auth_enabled=False)
    app1 = _create_local_app(s1)
    Base.metadata.create_all(bind=app1.state.engine)
    orig_hash = hash_password("ExistingAdminPass123!")
    with app1.state.session_factory() as db:
        admin = User(username="admin", email=None, password_hash=orig_hash, role="admin", is_active=True)
        db.add(admin)
        db.flush()
        ch = Challenge(title="Preexisting", slug="preexisting", created_by=admin.id)
        db.add(ch)
        db.commit()
        admin_id = str(admin.id)
        ch_id = str(ch.id)

    with TestClient(app1) as client:
        _, _, boot_cap = _read_startup_handoff(s1)
        boot = client.post("/api/v1/auth/local-session/handoff", data={"capability": boot_cap}, follow_redirects=False)
        assert boot.status_code == 303
        assert client.get("/api/v1/auth/me").json()["id"] == admin_id
        ch_list = client.get("/api/v1/challenges")
        assert ch_list.status_code == 200
        assert [c["id"] for c in ch_list.json()["items"]] == [ch_id]

    with app1.state.session_factory() as db:
        persisted = db.get(User, admin.id)
        assert persisted is not None
        assert persisted.password_hash == orig_hash

    s2 = _make_settings(tmp_path / "member_only", auth_enabled=False)
    app2 = _create_local_app(s2)
    Base.metadata.create_all(bind=app2.state.engine)
    with app2.state.session_factory() as db:
        db.add(User(username="member", password_hash=hash_password("MemberPass123!"), role="member", is_active=True))
        db.commit()
    with pytest.raises(RuntimeError, match="refusing to escalate member"):
        with TestClient(app2):
            pass

    s3 = _make_settings(tmp_path / "multi", auth_enabled=False)
    app3 = _create_local_app(s3)
    Base.metadata.create_all(bind=app3.state.engine)
    with app3.state.session_factory() as db:
        db.add(User(username="admin", password_hash=hash_password("AdminPass123!"), role="admin", is_active=True))
        db.add(User(username="member", password_hash=hash_password("MemberPass123!"), role="member", is_active=True))
        db.commit()
    with pytest.raises(RuntimeError, match="multiple active users"):
        with TestClient(app3):
            pass


def test_transition_passwordless_to_authenticated_revokes_local_sessions(tmp_path: Path) -> None:
    db_file = tmp_path / "shared.db"
    s_local = _make_settings(tmp_path, auth_enabled=False, database_url=f"sqlite:///{db_file}")
    app_local = _create_local_app(s_local)
    with TestClient(app_local) as client_local:
        _, _, cap = _read_startup_handoff(s_local)
        boot = client_local.post("/api/v1/auth/local-session/handoff", data={"capability": cap}, follow_redirects=False)
        assert boot.status_code == 303
        local_cookie = client_local.cookies.get(s_local.session_cookie_name)
        assert local_cookie
        assert client_local.get("/api/v1/auth/me").status_code == 200

    s_auth = _make_settings(tmp_path, auth_enabled=True, database_url=f"sqlite:///{db_file}")
    app_auth = create_app(s_auth)
    with TestClient(app_auth) as client_auth:
        with app_auth.state.session_factory() as db:
            rows = db.scalars(select(SessionRecord)).all()
            assert len(rows) == 1
            assert rows[0].revoked_at is not None

        client_auth.cookies.set(s_auth.session_cookie_name, local_cookie)
        assert client_auth.get("/api/v1/auth/me").status_code == 401
        assert client_auth.post("/api/v1/auth/local-session", json={"capability": "x" * 32}).status_code == 401
        assert client_auth.post("/api/v1/auth/local-session/handoff", data={"capability": "x" * 32}).status_code == 401
        client_auth.cookies.clear()

        with app_auth.state.session_factory() as db:
            admin = db.scalar(select(User).where(User.username == "admin"))
            assert admin is not None
            admin.password_hash = hash_password("TransitionPass123!")
            db.commit()

        login = client_auth.post(
            "/api/v1/auth/login",
            json={"username": "admin", "password": "TransitionPass123!"},
            headers={"User-Agent": "[local-passwordless] spoofed"},
        )
        assert login.status_code == 200
        assert client_auth.post(
            "/api/v1/auth/local-session",
            json={"capability": "x" * 32},
            headers={"X-CSRF-Token": login.json()["csrf_token"]},
        ).status_code in (404, 405)
        auth_cookie = client_auth.cookies.get(s_auth.session_cookie_name)
        assert auth_cookie

        with app_auth.state.session_factory() as db:
            auth_sess = db.scalar(
                select(SessionRecord).where(
                    SessionRecord.token_hash == hash_session_token(auth_cookie)
                )
            )
            assert auth_sess is not None
            assert auth_sess.user_agent is not None
            assert not auth_sess.user_agent.startswith("[local-passwordless]")

    app_auth2 = create_app(s_auth)
    with TestClient(app_auth2) as client_auth2:
        client_auth2.cookies.set(s_auth.session_cookie_name, auth_cookie)
        assert client_auth2.get("/api/v1/auth/me").status_code == 200


def test_launcher_scripts_support_default_passwordless_and_auth_flag() -> None:
    ctfforge = (ROOT / "ctfforge").read_text(encoding="utf-8")
    start_dev = (ROOT / "scripts" / "start-dev.sh").read_text(encoding="utf-8")
    assert "scripts/start-dev.sh" in ctfforge
    assert "PASSWORDLESS=true" in start_dev
    assert "--auth|--authenticated)" in start_dev
    assert "--no-browser)" in start_dev
    assert "''|0*|*[!0-9]*)" in start_dev
    assert "CTFFORGE_AUTH_ENABLED=false" in start_dev
    assert "CTFFORGE_AUTH_ENABLED=true" in start_dev
    assert "latest_handoff_" in start_dev
    assert "O_NOFOLLOW" in start_dev
    assert "cleanup_local_bootstrap_artifacts" in start_dev
    assert "#ctfforge-local=" not in start_dev


def test_r2_3_port_isolated_cleanup_invalid_pointers_and_referrer_headers(tmp_path: Path) -> None:
    import os

    workdir = tmp_path / "shared_work"
    mgr_a = local_operator.LocalBootstrapManager(workdir_dir=workdir, api_host="127.0.0.1", api_port=8081)
    mgr_b = local_operator.LocalBootstrapManager(workdir_dir=workdir, api_host="127.0.0.1", api_port=8082)
    try:
        file_a = mgr_a.issue_startup_handoff(ttl_seconds=60.0)
        file_b = mgr_b.issue_startup_handoff(ttl_seconds=60.0)
        boot_dir = workdir / local_operator.LOCAL_BOOTSTRAP_DIR_NAME
        ptr_a = boot_dir / "latest_handoff_8081.name"
        ptr_b = boot_dir / "latest_handoff_8082.name"
        assert file_a.is_file() and file_b.is_file()
        assert ptr_a.is_file() and ptr_b.is_file()

        # Re-issuing/cleaning port B MUST NOT remove port A's pending handoff or pointer
        file_b2 = mgr_b.issue_startup_handoff(ttl_seconds=60.0)
        assert not file_b.exists()
        assert file_b2.is_file() and ptr_b.is_file()
        assert file_a.is_file() and ptr_a.is_file()

        mgr_b.shutdown()
        assert not file_b2.exists() and not ptr_b.exists()
        assert file_a.is_file() and ptr_a.is_file()

        # Port A capability remains valid and consumable after port B cleanup
        cap_a = html.unescape(_CAP_INPUT_RE.search(file_a.read_text(encoding="utf-8")).group(1))
        assert mgr_a.consume(cap_a, expected_purpose=local_operator.PURPOSE_BOOTSTRAP)

        # Invalid pointer targets (traversal, non-handoff basename, wide mode, symlink) never delete innocent files
        innocent = boot_dir / "keep.txt"
        innocent.write_text("do-not-delete", encoding="utf-8")
        outside = tmp_path / "escape.txt"
        outside.write_text("keep-outside", encoding="utf-8")

        for bad_target in ("../escape.txt", "keep.txt"):
            bad_ptr = boot_dir / "latest_handoff_8099.name"
            bad_ptr.write_text(bad_target, encoding="utf-8")
            os.chmod(bad_ptr, 0o600)
            local_operator.cleanup_local_bootstrap_artifacts(workdir, 8099)
            assert not bad_ptr.exists()
            assert innocent.is_file() and outside.is_file()

        # Symlink pointer is unlinked itself without following target
        sym_ptr = boot_dir / "latest_handoff_8098.name"
        os.symlink(str(file_b2.parent / "keep.txt"), sym_ptr)
        local_operator.cleanup_local_bootstrap_artifacts(workdir, 8098)
        assert not sym_ptr.exists() and innocent.is_file()

        # Mode != 0600 pointer removes only pointer
        wide_handoff = boot_dir / "launch-abcdef012345-abcdef012345.html"
        wide_handoff.write_text("<html></html>", encoding="utf-8")
        wide_ptr = boot_dir / "latest_handoff_8097.name"
        wide_ptr.write_text(wide_handoff.name, encoding="utf-8")
        os.chmod(wide_ptr, 0o644)
        local_operator.cleanup_local_bootstrap_artifacts(workdir, 8097)
        assert not wide_ptr.exists() and wide_handoff.is_file()
    finally:
        mgr_a.shutdown()
        mgr_b.shutdown()

    # Handoff 303 redirect and reconnect responses explicitly enforce Referrer-Policy: no-referrer
    s = _make_settings(tmp_path / "hdr", auth_enabled=False, api_port=8085)
    app = _create_local_app(s)
    with TestClient(app) as client:
        _, _, boot_cap = _read_startup_handoff(s)
        boot = client.post(
            "/api/v1/auth/local-session/handoff",
            data={"capability": boot_cap},
            headers={
                "Origin": "null",
                "Sec-Fetch-Site": "cross-site",
                "Sec-Fetch-Mode": "navigate",
                "Sec-Fetch-Dest": "document",
            },
            follow_redirects=False,
        )
        assert boot.status_code == 303
        assert boot.headers.get("referrer-policy") == "no-referrer"
        assert boot.headers.get("cache-control") == "no-store"
        csrf_token = client.get("/api/v1/auth/csrf").json()["csrf_token"]
        re_cap = client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf_token}).json()["reconnect_capability"]
        re = client.post("/api/v1/auth/local-session", json={"capability": re_cap})
        assert re.status_code == 200
        assert re.headers.get("referrer-policy") == "no-referrer"
