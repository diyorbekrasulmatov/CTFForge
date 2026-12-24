"""Consent to include confirmations is bound to the authorized report scope."""

from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from sqlalchemy import event, select

from app.api.v1 import findings
from app.core.logging import clear_custom_flag_regexes
from app.db.models import AuditLog, Challenge, Flag, User
from app.db.write import reserve_writer
from app.schemas.findings import ReportExportRequest
from app.services.challenges import add_encrypted_flag


@pytest.mark.parametrize("combined", [False, True])
@pytest.mark.parametrize("change", ["actor", "transfer", "archive", "rule", "unconfirm", "unchanged"])
def test_audited_export_rechecks_scope_and_confirmations(app, monkeypatch, combined, change):
    factory = app.state.session_factory
    cipher = app.state.vault_cipher
    with factory() as db:
        actor = db.scalar(select(User).where(User.role == "member"))
        other = db.scalar(select(User).where(User.role == "admin"))
        ch = Challenge(title="Study", slug="study", status="solved", created_by=actor.id)
        db.add(ch)
        db.flush()
        row, _ = add_encrypted_flag(
            db, cipher=cipher, challenge=ch, raw_value="sample", status_val="confirmed", source_type="manual",
        )
        db.commit()
        uid, other_id, cid, fid = actor.id, other.id, ch.id, row.id

    def change_scope(_session):
        with factory.begin() as writer:
            if change == "transfer":
                writer.get(Challenge, cid).created_by = other_id
            elif change == "archive":
                writer.get(Challenge, cid).status = "archived"
            elif change == "rule":
                writer.get(Challenge, cid).flag_format_regex = r"CASE_[0-9]{3}"
            elif change == "unconfirm":
                writer.get(Flag, fid).status = "candidate"

    def context(_request, db):
        reserve_writer(db)
        return SimpleNamespace(user=db.get(User, other_id if change == "actor" else uid))

    monkeypatch.setattr(findings, "get_write_context", context)
    request = SimpleNamespace(client=None)
    try:
        with factory() as reader:
            user = reader.get(User, uid)
            event.listen(reader, "after_rollback", change_scope, once=True)

            def export():
                if combined:
                    return findings.export_solved_reports(request, True, user, reader, cipher)
                return findings.export_challenge_report(
                    cid, ReportExportRequest(include_flag=True), request, user, reader, cipher,
                )

            if change == "unchanged":
                assert export().included_flag
            else:
                with pytest.raises(HTTPException) as error:
                    export()
                assert error.value.status_code in (401, 403, 409)
        with factory() as check:
            assert (check.scalar(select(AuditLog.id)) is not None) == (change == "unchanged")
    finally:
        clear_custom_flag_regexes()
