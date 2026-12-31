"""Phase 8 R0.1 regression tests:
- QA-A-01 & QA-K-04: Validation error sanitization (no password or oversized input echo)
- QA-A-02: Cache-Control: no-store across all /api/v1/auth/* success and error paths
- QA-A-04: Login/logout Set-Cookie attribute parity (secure=False and secure=True)
- QA-A-05: Persistent account lockout public response parity vs nonexistent user
- QA-A-03: Machine-readable csrf_invalid vs forbidden 403 distinction
"""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path

from cryptography.fernet import Fernet
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.config import JobBackendType, RunMode, Settings
from app.core.crypto import hash_password
from app.core.security import LoginRateLimiter
from app.db.base import Base, utc_now
from app.db.models import AuditLog, SessionRecord, User
from app.main import create_app


def _build_isolated_app(tmp_path: Path, *, cookie_secure: bool = False) -> FastAPI:
    db_file = tmp_path / "r01.db"
    settings = Settings(
        run_mode=RunMode.TEST,
        debug=False,
        auth_enabled=True,
        allow_host_execution=True,
        secret_key="r01-test-secret-key-not-production-value-0001",
        encryption_keys=[Fernet.generate_key().decode("ascii")],
        database_url=f"sqlite:///{db_file}",
        storage_dir=tmp_path / "storage",
        workdir_dir=tmp_path / "workdir",
        job_backend=JobBackendType.INLINE,
        cookie_secure=cookie_secure,
        login_rate_limit_attempts=5,
        login_rate_limit_window_seconds=60,
    )
    app = create_app(settings)
    Base.metadata.create_all(bind=app.state.engine)
    with app.state.session_factory() as db:
        if db.scalar(select(User).where(User.username == "admin_r01")) is None:
            db.add_all(
                [
                    User(
                        username="admin_r01",
                        email="admin@r01.local",
                        password_hash=hash_password("AdminR01Pass!2026"),
                        role="admin",
                        is_active=True,
                    ),
                    User(
                        username="member_r01",
                        email="m1@r01.local",
                        password_hash=hash_password("MemberR01Pass!2026"),
                        role="member",
                        is_active=True,
                    ),
                    User(
                        username="member_two_r01",
                        email="m2@r01.local",
                        password_hash=hash_password("MemberTwoR01!2026"),
                        role="member",
                        is_active=True,
                    ),
                ]
            )
            db.commit()
    return app


def _login(cli: TestClient, username: str, password: str) -> str:
    r = cli.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return str(r.json()["csrf_token"])


def test_r01_validation_sanitization_credentials_and_writeups(
    admin_client: tuple[TestClient, str],
    client: TestClient,
) -> None:
    """QA-A-01 & QA-K-04: 422 responses never echo passwords or oversized submitted fields."""
    adm_cli, adm_csrf = admin_client

    # 1. Login missing username with supplied synthetic password
    synth_pw_1 = "SynthLoginSecret!9981"
    r1 = client.post("/api/v1/auth/login", json={"password": synth_pw_1})
    assert r1.status_code == 422
    assert synth_pw_1 not in r1.text
    assert all("input" not in item for item in (r1.json()["error"]["details"] or []))
    assert any(item["loc"] == ["body", "username"] for item in r1.json()["error"]["details"])

    # 2. Login oversized password (>256 chars)
    synth_pw_over = "SynthOverPass_" + ("X" * 300)
    r2 = client.post("/api/v1/auth/login", json={"username": "admin", "password": synth_pw_over})
    assert r2.status_code == 422
    assert "SynthOverPass_" not in r2.text
    assert all("input" not in item for item in (r2.json()["error"]["details"] or []))

    # 3. User creation with too-short password (<8 chars)
    synth_short = "Sh0rt!"
    r3 = adm_cli.post(
        "/api/v1/users",
        json={"username": "shortpw_u", "password": synth_short, "role": "member"},
        headers={"X-CSRF-Token": adm_csrf},
    )
    assert r3.status_code == 422
    assert synth_short not in r3.text
    assert any(item["loc"] == ["body", "password"] for item in r3.json()["error"]["details"])

    # 4. User creation with oversized password (>256 chars)
    synth_u_over = "UserCreateSecret_" + ("Y" * 300)
    r4 = adm_cli.post(
        "/api/v1/users",
        json={"username": "overpw_u", "password": synth_u_over, "role": "member"},
        headers={"X-CSRF-Token": adm_csrf},
    )
    assert r4.status_code == 422
    assert "UserCreateSecret_" not in r4.text

    # 5 & 6. Oversized writeup body & oversized writeup title
    ch = adm_cli.post(
        "/api/v1/challenges",
        json={"title": "R01 Writeup Val", "category": "misc"},
        headers={"X-CSRF-Token": adm_csrf},
    )
    assert ch.status_code == 201
    cid = ch.json()["id"]

    big_body = "OVERBODY_MARKER_" + ("Z" * 150_000)
    r5 = adm_cli.put(
        f"/api/v1/challenges/{cid}/writeup",
        json={"title": "Valid Title", "content_markdown": big_body},
        headers={"X-CSRF-Token": adm_csrf},
    )
    assert r5.status_code == 422
    assert "OVERBODY_MARKER_" not in r5.text
    assert len(r5.text) < 2048

    big_title = "OVERTITLE_MARKER_" + ("T" * 400)
    r6 = adm_cli.put(
        f"/api/v1/challenges/{cid}/writeup",
        json={"title": big_title, "content_markdown": "ok"},
        headers={"X-CSRF-Token": adm_csrf},
    )
    assert r6.status_code == 422
    assert "OVERTITLE_MARKER_" not in r6.text
    assert len(r6.text) < 2048

    # 7. Ordinary invalid field still provides useful loc, type, and msg feedback
    r7 = adm_cli.post(
        "/api/v1/users",
        json={"username": "badrole_u", "password": "ValidPassword!2026", "role": "superadmin"},
        headers={"X-CSRF-Token": adm_csrf},
    )
    assert r7.status_code == 422
    details7 = r7.json()["error"]["details"]
    assert isinstance(details7, list) and len(details7) == 1
    assert details7[0]["loc"] == ["body", "role"]
    assert details7[0]["msg"]
    assert "input" not in details7[0]

    # 8. Forensics 422 still returns details=None + Cache-Control: no-store
    r8 = adm_cli.post(
        f"/api/v1/forensics/challenges/{cid}/files/00000000-0000-0000-0000-000000000000/strings",
        json={"min_len": 4, "unexpected_field": "secret_echo_check"},
        headers={"X-CSRF-Token": adm_csrf},
    )
    assert r8.status_code == 422
    assert r8.json()["error"]["details"] is None
    assert r8.headers.get("Cache-Control") == "no-store"
    assert "secret_echo_check" not in r8.text


def test_r01_auth_endpoints_always_set_cache_control_no_store(tmp_path: Path) -> None:
    """QA-A-02: Every /api/v1/auth/* response (success and error) carries Cache-Control: no-store."""
    app = _build_isolated_app(tmp_path)
    with TestClient(app) as cli:
        # Unauthenticated errors
        assert cli.get("/api/v1/auth/me").headers.get("Cache-Control") == "no-store"
        assert cli.get("/api/v1/auth/csrf").headers.get("Cache-Control") == "no-store"
        assert cli.post("/api/v1/auth/logout").headers.get("Cache-Control") == "no-store"

        # Validation error & bad credentials
        r_422 = cli.post("/api/v1/auth/login", json={"password": "OnlyPassword123!"})
        assert r_422.status_code == 422
        assert r_422.headers.get("Cache-Control") == "no-store"

        r_401 = cli.post(
            "/api/v1/auth/login",
            json={"username": "member_r01", "password": "WrongPassword!"},
        )
        assert r_401.status_code == 401
        assert r_401.headers.get("Cache-Control") == "no-store"

        # Success paths
        r_login = cli.post(
            "/api/v1/auth/login",
            json={"username": "member_r01", "password": "MemberR01Pass!2026"},
        )
        assert r_login.status_code == 200
        assert r_login.headers.get("Cache-Control") == "no-store"
        csrf = r_login.json()["csrf_token"]

        r_me = cli.get("/api/v1/auth/me")
        assert r_me.status_code == 200
        assert r_me.headers.get("Cache-Control") == "no-store"

        r_csrf = cli.get("/api/v1/auth/csrf")
        assert r_csrf.status_code == 200
        assert r_csrf.headers.get("Cache-Control") == "no-store"

        # CSRF 403 & Origin 403 on logout
        r_csrf_fail = cli.post("/api/v1/auth/logout")
        assert r_csrf_fail.status_code == 403
        assert r_csrf_fail.headers.get("Cache-Control") == "no-store"

        r_orig_fail = cli.post(
            "/api/v1/auth/logout",
            headers={"X-CSRF-Token": csrf, "Origin": "https://evil.example"},
        )
        assert r_orig_fail.status_code == 403
        assert r_orig_fail.headers.get("Cache-Control") == "no-store"

        # Logout success
        r_logout = cli.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf})
        assert r_logout.status_code == 200
        assert r_logout.headers.get("Cache-Control") == "no-store"


def test_r01_logout_cookie_parity_secure_and_nonsecure(tmp_path: Path) -> None:
    """QA-A-04: Logout Set-Cookie matches login attributes for both cookie_secure modes."""
    for secure_flag in (False, True):
        sub = tmp_path / f"sec_{secure_flag}"
        sub.mkdir()
        app = _build_isolated_app(sub, cookie_secure=secure_flag)
        base_url = "https://testserver" if secure_flag else "http://testserver"
        with TestClient(app, base_url=base_url) as cli:
            r_login = cli.post(
                "/api/v1/auth/login",
                json={"username": "member_r01", "password": "MemberR01Pass!2026"},
            )
            assert r_login.status_code == 200
            csrf = r_login.json()["csrf_token"]
            raw_cookie = r_login.cookies.get("ctfforge_session")
            assert raw_cookie

            login_sc = r_login.headers.get("set-cookie", "")
            assert "ctfforge_session=" in login_sc
            assert "httponly" in login_sc.lower()
            assert "samesite=strict" in login_sc.lower()
            assert "path=/" in login_sc.lower()
            assert ("secure" in login_sc.lower()) is secure_flag

            r_logout = cli.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf})
            assert r_logout.status_code == 200
            logout_sc = r_logout.headers.get("set-cookie", "")
            assert "ctfforge_session=" in logout_sc
            assert "httponly" in logout_sc.lower()
            assert "samesite=strict" in logout_sc.lower()
            assert "path=/" in logout_sc.lower()
            assert ("secure" in logout_sc.lower()) is secure_flag
            assert "max-age=0" in logout_sc.lower() or "1970" in logout_sc

            # Replaying previously issued session cookie is rejected even if manually sent
            cli.cookies.set("ctfforge_session", raw_cookie)
            replay = cli.get("/api/v1/auth/me")
            assert replay.status_code == 401
            with app.state.session_factory() as db:
                sess = db.scalar(select(SessionRecord))
                assert sess is not None and sess.revoked_at is not None


def test_r01_persistent_lockout_response_parity_and_recovery(tmp_path: Path) -> None:
    """QA-A-05: Locked account public response matches nonexistent user without weakening lockout."""
    app = _build_isolated_app(tmp_path)
    with TestClient(app) as cli:
        # 1. Trigger persistent DB lockout via 5 failures
        for _ in range(5):
            r = cli.post(
                "/api/v1/auth/login",
                json={"username": "member_r01", "password": "WrongPassword!1"},
            )
            assert r.status_code == 401

        with app.state.session_factory() as db:
            usr = db.scalar(select(User).where(User.username == "member_r01"))
            assert usr is not None and usr.locked_until is not None
            initial_locked_until = usr.locked_until
            initial_fail_count = usr.failed_login_count

        # 2. Simulate fresh IP / reset in-memory limiter: compare locked user vs nonexistent user
        app.state.login_rate_limiter = LoginRateLimiter(max_attempts=5, window_seconds=60)
        r_locked = cli.post(
            "/api/v1/auth/login",
            json={"username": "member_r01", "password": "MemberR01Pass!2026"},  # even VALID password!
        )
        r_nonexist = cli.post(
            "/api/v1/auth/login",
            json={"username": "no_such_user_r01", "password": "MemberR01Pass!2026"},
        )
        assert r_locked.status_code == 401
        assert r_nonexist.status_code == 401
        assert r_locked.json() == r_nonexist.json()
        assert r_locked.cookies.get("ctfforge_session") is None

        # Verify DB lockout window and counter were NOT extended, while AuditLog recorded account_locked
        with app.state.session_factory() as db:
            usr = db.scalar(select(User).where(User.username == "member_r01"))
            assert usr is not None
            assert usr.locked_until == initial_locked_until
            assert usr.failed_login_count == initial_fail_count
            locked_audits = db.scalars(
                select(AuditLog).where(AuditLog.action == "auth.login.account_locked")
            ).all()
            assert len(locked_audits) >= 1

        # 3. Repeated attempts hit the exact same 429 rate-limit threshold for locked & nonexistent users
        for _ in range(4):
            assert (
                cli.post(
                    "/api/v1/auth/login",
                    json={"username": "member_r01", "password": "MemberR01Pass!2026"},
                ).status_code
                == 401
            )
            assert (
                cli.post(
                    "/api/v1/auth/login",
                    json={"username": "no_such_user_r01", "password": "MemberR01Pass!2026"},
                ).status_code
                == 401
            )
        r_locked_429 = cli.post(
            "/api/v1/auth/login",
            json={"username": "member_r01", "password": "MemberR01Pass!2026"},
        )
        r_nonexist_429 = cli.post(
            "/api/v1/auth/login",
            json={"username": "no_such_user_r01", "password": "MemberR01Pass!2026"},
        )
        assert r_locked_429.status_code == 429
        assert r_nonexist_429.status_code == 429
        assert r_locked_429.json() == r_nonexist_429.json()

    # 4. Simulate full application restart against the same DB: locked user still cannot log in
    restarted_app = _build_isolated_app(tmp_path)
    with TestClient(restarted_app) as cli2:
        r_restart_locked = cli2.post(
            "/api/v1/auth/login",
            json={"username": "member_r01", "password": "MemberR01Pass!2026"},
        )
        assert r_restart_locked.status_code == 401
        assert r_restart_locked.cookies.get("ctfforge_session") is None

        # 5. Expire lockout -> valid login succeeds cleanly
        with restarted_app.state.session_factory() as db:
            usr = db.scalar(select(User).where(User.username == "member_r01"))
            assert usr is not None
            usr.locked_until = utc_now() - timedelta(seconds=5)
            db.commit()
        restarted_app.state.login_rate_limiter.reset_for_user("testclient", "member_r01")

        r_ok = cli2.post(
            "/api/v1/auth/login",
            json={"username": "member_r01", "password": "MemberR01Pass!2026"},
        )
        assert r_ok.status_code == 200
        with restarted_app.state.session_factory() as db:
            usr = db.scalar(select(User).where(User.username == "member_r01"))
            assert usr is not None and usr.failed_login_count == 0 and usr.locked_until is None


def test_r01_csrf_403_code_distinct_from_rbac_and_origin_403(tmp_path: Path) -> None:
    """QA-A-03: Missing/invalid CSRF returns code=csrf_invalid; RBAC/ownership/Origin return code=forbidden."""
    app = _build_isolated_app(tmp_path)
    with TestClient(app) as c_m1, TestClient(app) as c_m2:
        h1 = {"X-CSRF-Token": _login(c_m1, "member_r01", "MemberR01Pass!2026")}
        h2 = {"X-CSRF-Token": _login(c_m2, "member_two_r01", "MemberTwoR01!2026")}

        ch = c_m1.post("/api/v1/challenges", json={"title": "Own Ch", "category": "misc"}, headers=h1)
        assert ch.status_code == 201
        cid = ch.json()["id"]

        # Missing CSRF -> csrf_invalid
        r_miss = c_m1.post("/api/v1/challenges", json={"title": "NoCsrf", "category": "misc"})
        assert r_miss.status_code == 403
        assert r_miss.json()["error"]["code"] == "csrf_invalid"

        # Invalid CSRF -> csrf_invalid
        r_bad = c_m1.post(
            "/api/v1/challenges",
            json={"title": "BadCsrf", "category": "misc"},
            headers={"X-CSRF-Token": "wrong-token"},
        )
        assert r_bad.status_code == 403
        assert r_bad.json()["error"]["code"] == "csrf_invalid"

        # Admin-role 403 -> forbidden (NOT csrf_invalid)
        r_admin = c_m1.post(
            "/api/v1/users",
            json={"username": "nope_u", "password": "ValidPassword!2026", "role": "member"},
            headers=h1,
        )
        assert r_admin.status_code == 403
        assert r_admin.json()["error"]["code"] == "forbidden"

        # Resource-ownership 403 -> forbidden (NOT csrf_invalid)
        r_owner = c_m2.patch(
            f"/api/v1/challenges/{cid}",
            json={"title": "Hijack"},
            headers=h2,
        )
        assert r_owner.status_code == 403
        assert r_owner.json()["error"]["code"] == "forbidden"

        # Disallowed Origin & Referer 403 -> forbidden (NOT csrf_invalid)
        r_origin = c_m1.post(
            "/api/v1/challenges",
            json={"title": "BadOrigin", "category": "misc"},
            headers={**h1, "Origin": "https://evil.example"},
        )
        assert r_origin.status_code == 403
        assert r_origin.json()["error"]["code"] == "forbidden"

        r_referer = c_m1.post(
            "/api/v1/challenges",
            json={"title": "BadRef", "category": "misc"},
            headers={**h1, "Referer": "https://evil.example/page"},
        )
        assert r_referer.status_code == 403
        assert r_referer.json()["error"]["code"] == "forbidden"
