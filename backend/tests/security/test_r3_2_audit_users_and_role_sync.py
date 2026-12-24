"""Phase 8 Batch R3.2 regression tests: AuditLog filters/pagination, User email hygiene, and Role-demotion UI sync.

Covers:
- QA-L-01: GET /api/v1/audit filters (`action`, `actor_user_id`, `target_type`, `created_after`,
  `created_before`), 400 on invalid date range, `actor_username` join, `.id.desc()` tie-breaker,
  multi-page pagination, and non-admin 403.
- QA-L-02: POST /api/v1/users strict optional email normalization/validation (`422` on malformed,
  `.local` accepted, whitespace->None, lowercase normalization, case-insensitive duplicate email `409`),
  plus `.id.desc()` tie-breaker and multi-page GET /api/v1/users.
- QA-L-05: Mid-session admin demotion backend immediate 403 + frontend `isRbacForbiddenError` /
  `syncUserRoleAfterRbacForbidden` wiring in `App.tsx`, `AuditLogView.tsx`, `AdminUsersView.tsx`,
  and `SettingsView.tsx`.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import uuid

from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.core.crypto import hash_password
from app.db.models import AuditLog, User


def test_r32_qa_l_01_audit_filters_actor_username_pagination_and_tiebreaker(
    app: FastAPI,
    admin_client: tuple[TestClient, str],
    member_client: tuple[TestClient, str],
) -> None:
    """GET /api/v1/audit supports filters, UTC bounds, actor_username, multi-page pagination, and .id.desc()."""
    adm_cli, _ = admin_client
    mem_cli, _ = member_client

    # Member cannot query audit logs
    assert mem_cli.get("/api/v1/audit").status_code == 403

    base_ts = datetime(2026, 12, 6, 12, 0, 0, tzinfo=timezone.utc)
    older_ts = base_ts - timedelta(hours=2)
    newer_ts = base_ts + timedelta(hours=2)
    id_low = uuid.UUID("00000000-0000-4000-8000-000000000001")
    id_high = uuid.UUID("ffffffff-ffff-4fff-8fff-ffffffffffff")

    with app.state.session_factory() as db:
        admin_id = db.scalar(select(User.id).where(User.username == "admin"))
        member_id = db.scalar(select(User.id).where(User.username == "member"))
        assert admin_id is not None and member_id is not None

        db.add_all(
            [
                AuditLog(
                    id=id_low,
                    actor_user_id=member_id,
                    action="r32.custom_event",
                    target_type="challenge",
                    target_id="c-1",
                    created_at=base_ts,
                ),
                AuditLog(
                    id=id_high,
                    actor_user_id=member_id,
                    action="r32.custom_event",
                    target_type="challenge",
                    target_id="c-2",
                    created_at=base_ts,
                ),
                AuditLog(
                    actor_user_id=admin_id,
                    action="r32.other_event",
                    target_type="user",
                    target_id="u-1",
                    created_at=older_ts,
                ),
                AuditLog(
                    actor_user_id=admin_id,
                    action="r32.custom_event",
                    target_type="hint",
                    target_id="h-1",
                    created_at=newer_ts,
                ),
            ]
        )
        db.commit()

    # Action + target_type + actor_user_id filter
    r_filt = adm_cli.get(
        "/api/v1/audit",
        params={
            "action": "r32.custom_event",
            "target_type": "challenge",
            "actor_user_id": str(member_id),
        },
    )
    assert r_filt.status_code == 200, r_filt.text
    body = r_filt.json()
    assert body["meta"]["total"] == 2
    assert [item["id"] for item in body["items"]] == [str(id_high), str(id_low)]
    assert all(item["actor_username"] == "member" for item in body["items"])

    # Date range filter isolates older record
    r_older = adm_cli.get(
        "/api/v1/audit",
        params={
            "action": "r32.other_event",
            "created_after": (older_ts - timedelta(minutes=1)).isoformat(),
            "created_before": (older_ts + timedelta(minutes=1)).isoformat(),
        },
    )
    assert r_older.status_code == 200, r_older.text
    assert r_older.json()["meta"]["total"] == 1
    assert r_older.json()["items"][0]["actor_username"] == "admin"

    # Invalid date range rejected with 400
    r_bad_dates = adm_cli.get(
        "/api/v1/audit",
        params={
            "created_after": newer_ts.isoformat(),
            "created_before": older_ts.isoformat(),
        },
    )
    assert r_bad_dates.status_code == 400

    # Multi-page pagination across custom action
    r_p1 = adm_cli.get("/api/v1/audit", params={"action": "r32.custom_event", "limit": 2, "offset": 0})
    r_p2 = adm_cli.get("/api/v1/audit", params={"action": "r32.custom_event", "limit": 2, "offset": 2})
    assert r_p1.status_code == 200 and r_p2.status_code == 200
    assert r_p1.json()["meta"]["total"] == 3
    ids_p1 = [i["id"] for i in r_p1.json()["items"]]
    ids_p2 = [i["id"] for i in r_p2.json()["items"]]
    assert len(ids_p1) == 2 and len(ids_p2) == 1
    assert set(ids_p1).isdisjoint(set(ids_p2))


def test_r32_qa_l_02_user_email_validation_uniqueness_and_pagination(
    app: FastAPI,
    admin_client: tuple[TestClient, str],
) -> None:
    """User creation validates/lowercases optional email, enforces case-insensitive uniqueness, and list_users paginates deterministically."""
    adm_cli, adm_csrf = admin_client
    hdr = {"X-CSRF-Token": adm_csrf}

    # Invalid email formats rejected with 422
    for bad_email in ["not-an-email", "a@b", "user@-bad.com", "a..b@example.com", ".lead@example.com"]:
        r_bad = adm_cli.post(
            "/api/v1/users",
            json={
                "username": f"bad_{abs(hash(bad_email)) % 10000}",
                "email": bad_email,
                "password": "ValidPassword123!",
                "role": "member",
            },
            headers=hdr,
        )
        assert r_bad.status_code == 422, f"{bad_email} unexpectedly accepted: {r_bad.text}"

    # Whitespace-only email normalizes cleanly to None (two users with blank email do not collide)
    r_blank1 = adm_cli.post(
        "/api/v1/users",
        json={"username": "blank_user_1", "email": "   ", "password": "ValidPassword123!", "role": "member"},
        headers=hdr,
    )
    r_blank2 = adm_cli.post(
        "/api/v1/users",
        json={"username": "blank_user_2", "email": "", "password": "ValidPassword123!", "role": "member"},
        headers=hdr,
    )
    assert r_blank1.status_code == 201 and r_blank1.json()["email"] is None
    assert r_blank2.status_code == 201 and r_blank2.json()["email"] is None

    # Mixed-case valid email + .local internal domain accepted and lowercased
    r_mixed = adm_cli.post(
        "/api/v1/users",
        json={
            "username": "mixed_mail_op",
            "email": "  Operator.One@CTFForge.Local ",
            "password": "ValidPassword123!",
            "role": "member",
        },
        headers=hdr,
    )
    assert r_mixed.status_code == 201, r_mixed.text
    assert r_mixed.json()["email"] == "operator.one@ctfforge.local"

    # Case-variant duplicate email rejected with 409 Conflict
    r_dup = adm_cli.post(
        "/api/v1/users",
        json={
            "username": "other_op",
            "email": "operator.one@ctfforge.local",
            "password": "ValidPassword123!",
            "role": "member",
        },
        headers=hdr,
    )
    assert r_dup.status_code == 409

    # Tie-breaker .id.desc() when two users share identical created_at + multi-page list_users
    same_ts = datetime(2026, 12, 6, 9, 0, 0, tzinfo=timezone.utc)
    u_low = uuid.UUID("00000000-0000-4000-8000-000000000002")
    u_high = uuid.UUID("ffffffff-ffff-4fff-8fff-ffffffffffff")
    with app.state.session_factory() as db:
        db.add_all(
            [
                User(
                    id=u_low,
                    username="tie_low_uuid",
                    email=None,
                    password_hash=hash_password("ValidPass123!"),
                    role="member",
                    is_active=True,
                    created_at=same_ts,
                ),
                User(
                    id=u_high,
                    username="tie_high_uuid",
                    email=None,
                    password_hash=hash_password("ValidPass123!"),
                    role="member",
                    is_active=True,
                    created_at=same_ts,
                ),
            ]
        )
        db.commit()

    page1 = adm_cli.get("/api/v1/users", params={"limit": 3, "offset": 0}).json()
    page2 = adm_cli.get("/api/v1/users", params={"limit": 3, "offset": 3}).json()
    page3 = adm_cli.get("/api/v1/users", params={"limit": 3, "offset": 6}).json()
    assert page1["meta"]["total"] == 7
    all_ids = [u["id"] for p in (page1, page2, page3) for u in p["items"]]
    assert len(all_ids) == 7
    assert len(set(all_ids)) == 7
    assert all_ids.index(str(u_high)) < all_ids.index(str(u_low))


def test_r32_qa_l_05_demoted_admin_immediate_403_and_ui_sync_wiring(
    app: FastAPI,
) -> None:
    """Mid-session admin demotion immediately blocks admin routes (403) and UI sync hooks are wired."""
    with app.state.session_factory() as db:
        temp_admin = User(
            username="r32_temp_admin",
            email="tempadmin@ctfforge.local",
            password_hash=hash_password("TempAdmin123!"),
            role="admin",
            is_active=True,
        )
        db.add(temp_admin)
        db.commit()
        temp_id = temp_admin.id

    with TestClient(app) as cli:
        login = cli.post(
            "/api/v1/auth/login",
            json={"username": "r32_temp_admin", "password": "TempAdmin123!"},
        )
        assert login.status_code == 200
        csrf = str(login.json()["csrf_token"])
        assert cli.get("/api/v1/audit").status_code == 200

        # Demote user in DB mid-session
        with app.state.session_factory() as db:
            row = db.get(User, temp_id)
            assert row is not None
            row.role = "member"
            db.commit()

        # Backend immediately returns RBAC 403 (not csrf_invalid) and /auth/me reflects member
        r_audit = cli.get("/api/v1/audit")
        assert r_audit.status_code == 403
        assert r_audit.json()["error"]["code"] != "csrf_invalid"

        r_set = cli.put(
            "/api/v1/settings",
            json={"key": "demoted_test", "value": "x", "is_secret": False},
            headers={"X-CSRF-Token": csrf},
        )
        assert r_set.status_code == 403
        assert r_set.json()["error"]["code"] != "csrf_invalid"

        r_me = cli.get("/api/v1/auth/me")
        assert r_me.status_code == 200
        assert r_me.json()["role"] == "member"

    # Frontend static wiring invariants for QA-L-01, QA-L-02, QA-L-05
    repo_root = Path(__file__).resolve().parents[3]
    app_src = (repo_root / "frontend" / "src" / "App.tsx").read_text(encoding="utf-8")
    audit_src = (repo_root / "frontend" / "src" / "features" / "audit" / "AuditLogView.tsx").read_text(
        encoding="utf-8"
    )
    users_src = (
        repo_root / "frontend" / "src" / "features" / "admin" / "AdminUsersView.tsx"
    ).read_text(encoding="utf-8")
    settings_src = (
        repo_root / "frontend" / "src" / "features" / "settings" / "SettingsView.tsx"
    ).read_text(encoding="utf-8")

    assert "syncUserRoleAfterRbacForbidden" in app_src
    assert "handleRbacForbidden" in app_src
    assert "localStorage" not in app_src
    assert "sessionStorage" not in app_src
    assert "isRbacForbiddenError" in audit_src
    assert "formatAuditActorDisplay" in audit_src
    assert "Previous" in audit_src and "Next" in audit_src
    assert "isRbacForbiddenError" in users_src
    assert "validateAdminUserDraft" in users_src
    assert "Previous" in users_src and "Next" in users_src
    assert "isRbacForbiddenError" in settings_src
