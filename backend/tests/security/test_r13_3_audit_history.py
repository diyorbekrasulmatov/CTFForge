"""Historical audit metadata must follow the linked challenge's current policy."""

import uuid

from fastapi import Request
from sqlalchemy import event, select

from app.api.v1.audit import list_audit_events
from app.api.v1.challenges import create_challenge
from app.core.logging import clear_custom_flag_regexes, scrub_sensitive_data
from app.db.models import AuditLog, Challenge, User
from app.schemas.challenges import ChallengeCreateRequest
from app.services.audit import log_audit


def test_archived_rule_protects_existing_audit_metadata_in_one_query(app):
    clear_custom_flag_regexes()
    marker = "Archive" + uuid.uuid4().hex[:8]
    try:
        with app.state.session_factory() as db:
            admin = db.scalar(select(User).where(User.role == "admin"))
            created = create_challenge(
                ChallengeCreateRequest(title="old " + marker), Request({"type": "http"}), admin, db
            )
            challenge = db.get(Challenge, created.id)
            for target, action, field in (
                ("writeup", "writeup.saved", "title"),
                ("challenge_file", "crypto.file_loaded", "filename"),
            ):
                log_audit(
                    db, actor_user_id=admin.id, action=action, target_type=target,
                    target_id=str(uuid.uuid4()), metadata={
                        "challenge_id": str(created.id), field: marker, "nested": [{marker: marker}],
                    },
                )
            db.commit()
            creation = db.scalar(select(AuditLog).where(AuditLog.action == "challenge.created"))
            original = creation.metadata_json.copy()
            assert marker in original["title"]
            challenge.flag_format_regex = r"Archive[0-9a-f]{8}"
            db.commit()
            assert scrub_sensitive_data(marker) != marker
            challenge.status = "archived"
            db.commit()
            assert scrub_sensitive_data(marker) == marker

            queries = []

            def count_reads(conn, cursor, statement, parameters, context, executemany):
                if statement.lstrip().upper().startswith("SELECT"):
                    queries.append(statement)

            event.listen(app.state.engine, "before_cursor_execute", count_reads)
            try:
                page = list_audit_events(200, 0, None, None, None, None, None, admin, db)
            finally:
                event.remove(app.state.engine, "before_cursor_execute", count_reads)
            assert page["meta"] == {"total": 3, "offset": 0, "limit": 200}
            assert all(item.actor_username == admin.username for item in page["items"])
            assert not any(marker in item.model_dump_json() for item in page["items"])
            by_action = {item.action: item.metadata_json for item in page["items"]}
            assert by_action["challenge.created"]["title"] == "old [REDACTED]"
            assert by_action["writeup.saved"]["title"] == "[REDACTED]"
            assert by_action["crypto.file_loaded"]["filename"] == "[REDACTED]"
            assert len(queries) <= 4  # count, page, actors and challenge rules
            assert creation.metadata_json == original and not db.dirty
            assert scrub_sensitive_data(marker) == marker
    finally:
        clear_custom_flag_regexes()


def test_archived_rules_are_row_scoped_and_merge_with_active_matches(app):
    clear_custom_flag_regexes()
    try:
        with app.state.session_factory() as db:
            admin = db.scalar(select(User).where(User.role == "admin"))
            names = ("first", "second", "active")
            for name, rule in zip(
                names, (r"Archive[0-9a-f]{8}", r"Other[0-9a-f]{8}", r"Archive[0-9a-f]{4}"),
                strict=True,
            ):
                ch = Challenge(
                    title=name, slug=name, flag_format_regex=rule,
                    status="new" if name == "active" else "archived",
                )
                db.add(ch)
                db.flush()
                if name != "active":
                    db.add(AuditLog(
                        action=name, target_type="challenge", target_id=str(ch.id),
                        metadata_json={
                            "title": "Archive" + uuid.uuid4().hex[:8],
                            "nested": {"token": "blocked"},
                            "label": "Other" + uuid.uuid4().hex[:8],
                        },
                    ))
            db.commit()
            page = list_audit_events(10, 0, None, None, None, None, None, admin, db)
            by_action = {item.action: item.metadata_json for item in page["items"]}
            assert by_action["first"]["title"] == "[REDACTED]"
            assert by_action["first"]["label"].startswith("Other")
            assert by_action["second"]["label"] == "[REDACTED]"
            assert by_action["first"]["nested"]["token"] == "[REDACTED]"
    finally:
        clear_custom_flag_regexes()


def test_unresolvable_history_withholds_metadata_and_preserves_unrelated_events(app):
    with app.state.session_factory() as db:
        admin = db.scalar(select(User).where(User.role == "admin"))
        ch = Challenge(title="legacy", slug="legacy", status="archived", flag_format_regex="[")
        db.add(ch)
        db.flush()
        db.add_all([
            AuditLog(action="broken", target_type="challenge", target_id=str(ch.id),
                     metadata_json={"title": "unavailable"}),
            AuditLog(action="unknown", target_type="challenge", target_id=str(uuid.uuid4()),
                     metadata_json={"title": "unavailable"}),
            AuditLog(action="invalid", target_type="writeup",
                     metadata_json={"challenge_id": [], "title": "unavailable"}),
            AuditLog(action="missing", target_type="challenge_file",
                     metadata_json={"filename": "unavailable"}),
            AuditLog(action="unrelated", target_type="user", metadata_json={"role": "member"}),
        ])
        db.commit()
        page = list_audit_events(10, 0, None, None, None, None, None, admin, db)
        assert {item.action: item.metadata_json for item in page["items"]} == {
            "broken": None, "unknown": None, "invalid": None, "missing": None,
            "unrelated": {"role": "member"},
        }
