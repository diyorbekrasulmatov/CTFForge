"""SQLite write ordering, authentication CPU windows, and stale identity regression tests."""

from __future__ import annotations

import secrets
from typing import Any

from sqlalchemy import event, select

from app.api.v1 import auth, users
from app.core.crypto import hash_password
from app.db.models import SessionRecord, User


def test_all_twenty_audited_mutations_are_write_first(app: Any, admin_client: Any) -> None:
    client, csrf = admin_client
    headers = {"X-CSRF-Token": csrf}
    transactions: list[list[str]] = []
    engine = app.state.engine
    writes = {"INSERT", "UPDATE", "DELETE"}
    calls = 0

    def begin(conn: Any) -> None:
        operations: list[str] = []
        conn.info["wal_test_ops"] = operations
        transactions.append(operations)

    def record(conn: Any, cursor: Any, sql: str, *_: Any) -> None:
        op = sql.lstrip().split(None, 1)[0].upper()
        if op in writes or op == "SELECT":
            conn.info["wal_test_ops"].append(op)

    def check(method: str, path: str, **kwargs: Any) -> dict[str, Any]:
        nonlocal calls
        transactions.clear()
        resp = client.request(method, "/api/v1" + path, headers=headers, **kwargs)
        assert resp.is_success, (method, path, resp.status_code)
        mutations = [tx for tx in transactions if writes.intersection(tx)]
        assert mutations, (method, path)
        assert all(tx[0] in writes for tx in mutations), (method, path, mutations)
        calls += 1
        return resp.json()

    account = {"username": "wal_test", "password": secrets.token_urlsafe(24)}
    event.listen(engine, "begin", begin)
    event.listen(engine, "before_cursor_execute", record)
    try:
        check("POST", "/users", json=account)
        check("PUT", "/settings", json={"key": "welcometext", "value": "ok"})
        cid = check("POST", "/challenges", json={"title": "write first"})["id"]
        challenge = f"/challenges/{cid}"
        for kind in ("hints", "findings", "notes"):
            url = f"{challenge}/{kind}"
            item = check("POST", url, json={"title": "first"})
            check("PATCH", f"{url}/{item['id']}", json={"title": "revised"})
            if kind != "hints":
                check("DELETE", f"{url}/{item['id']}")
        row = check("POST", challenge + "/flags", json={"value": secrets.token_hex(12)})
        check("PATCH", f"{challenge}/flags/{row['id']}", json={"status": "rejected"})
        check("PUT", challenge + "/writeup", json={"title": "notes"})
        check("POST", challenge + "/report/export", json={"include_flag": True})
        check("GET", "/reports/export-solved?include_flag=true")
        check("POST", "/crypto/autosolve", json={"challenge_id": cid, "text": "abc", "max_depth": 1})
        upload = client.post(
            "/api/v1" + challenge + "/files", headers=headers,
            files={"file": ("sample.txt", b"example", "text/plain")},
        )
        assert upload.status_code == 201
        check("GET", f"/forensics{challenge}/files/{upload.json()['id']}/overview")
        check("POST", "/auth/logout")
        check("POST", "/auth/login", json=account)
        assert calls == 20
    finally:
        event.remove(engine, "before_cursor_execute", record)
        event.remove(engine, "begin", begin)


def test_account_replaced_during_verification_never_issues_session(
    app: Any, admin_client: Any, monkeypatch: Any,
) -> None:
    client, csrf = admin_client
    account = {"username": "race_user", "password": secrets.token_urlsafe(24)}
    pool = app.state.engine.pool
    checked_out: list[int] = []

    def hash_outside_transaction(value: str) -> str:
        checked_out.append(pool.checkedout())
        return hash_password(value)

    monkeypatch.setattr(users, "hash_password", hash_outside_transaction)
    created = client.post("/api/v1/users", headers={"X-CSRF-Token": csrf}, json=account)
    assert created.status_code == 201
    replacement = hash_password(secrets.token_urlsafe(24))
    original_verify = auth.verify_password_constant_time

    def rotate_during_verify(value: str, hashed: str | None) -> bool:
        checked_out.append(pool.checkedout())
        verified = original_verify(value, hashed)
        assert verified
        with app.state.session_factory() as db:
            row = db.scalar(select(User).where(User.username == account["username"]))
            row.password_hash = replacement
            db.commit()
        return verified

    monkeypatch.setattr(auth, "verify_password_constant_time", rotate_during_verify)
    monkeypatch.setattr(auth, "needs_password_rehash", lambda _: True)
    monkeypatch.setattr(auth, "hash_password", hash_outside_transaction)
    response = client.post("/api/v1/auth/login", json=account)
    assert response.status_code == 401
    assert checked_out == [0, 0, 0]
    assert "set-cookie" not in response.headers
    with app.state.session_factory() as db:
        row = db.scalar(select(User).where(User.username == account["username"]))
        assert row.password_hash == replacement
        assert row.failed_login_count == 0
        assert db.scalar(select(SessionRecord.id).where(SessionRecord.user_id == row.id)) is None


def test_demotion_during_user_creation_blocks_write(
    app: Any, admin_client: Any, monkeypatch: Any,
) -> None:
    client, csrf = admin_client

    def demote(value: str) -> str:
        with app.state.session_factory() as db:
            admin = db.scalar(select(User).where(User.role == "admin"))
            admin.role = "member"
            db.commit()
        return hash_password(value)

    monkeypatch.setattr(users, "hash_password", demote)
    response = client.post(
        "/api/v1/users", headers={"X-CSRF-Token": csrf},
        json={"username": "not_created", "password": secrets.token_urlsafe(24)},
    )
    assert response.status_code == 403
    with app.state.session_factory() as db:
        assert db.scalar(select(User.id).where(User.username == "not_created")) is None


def test_demotion_before_job_and_analysis_write(app, member_client, admin_client, monkeypatch):
    """Authorization is checked again after the CPU/validation window."""
    from app.api.v1 import jobs
    from app.services import analyzer
    from app.db.models import AnalysisRun, Job
    from sqlalchemy import func

    member, member_csrf = member_client
    admin, admin_csrf = admin_client
    headers = {"X-CSRF-Token": member_csrf}
    cid = member.post("/api/v1/challenges", json={"title": "owned"}, headers=headers).json()["id"]
    base = f"/api/v1/challenges/{cid}"
    upload = member.post(base + "/files", files={"file": ("a.txt", b"demo")}, headers=headers)
    assert upload.status_code == 201
    fid = upload.json()["id"]
    original = jobs.validate_and_build_command

    def set_role(role):
        with app.state.session_factory() as db:
            db.scalar(select(User).where(User.username == "admin")).role = role
            db.commit()

    def demote_after_validation(*args, **kwargs):
        result = original(*args, **kwargs)
        set_role("member")
        return result

    def demote_after_analysis(*args, **kwargs):
        set_role("member")
        return {}

    with app.state.session_factory() as db:
        runs = db.scalar(select(func.count(AnalysisRun.id)))
    monkeypatch.setattr(jobs, "validate_and_build_command", demote_after_validation)
    admin_headers = {"X-CSRF-Token": admin_csrf}
    response = admin.post(base + "/jobs", headers=admin_headers, json={"tool_id": "file", "file_id": fid})
    assert response.status_code == 403
    set_role("admin")
    monkeypatch.setattr(analyzer, "analyze_file_blob", demote_after_analysis)
    response = admin.post(base + f"/files/{fid}/analyze", headers=admin_headers)
    assert response.status_code == 403
    with app.state.session_factory() as db:
        assert db.scalar(select(Job.id)) is None
        assert db.scalar(select(func.count(AnalysisRun.id))) == runs
