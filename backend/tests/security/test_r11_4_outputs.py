"""Serialized views must reapply the current policy without touching stored rows."""

import re
from types import SimpleNamespace

from sqlalchemy import select

from app import main
from app.api.v1.analysis import get_latest_analysis
from app.api.v1.audit import list_audit_events
from app.api.v1.challenges import list_challenge_files, list_timeline
from app.api.v1.findings import _build_report_filename, _scrub_evidence_structure
from app.api.v1.jobs import _serialize_jobs
from app.core.logging import clear_custom_flag_regexes
from app.db.models import (
    AnalysisResult, AnalysisRun, AuditLog, Challenge, ChallengeFile, Job,
    JobArtifact, TimelineEvent, User,
)
from app.services.challenges import serialize_challenge

PATTERN = r"X_[A-Z]{4}\{[A-Z]+\}"


def test_validation_work_is_aggregate_and_oversize_is_withheld(monkeypatch):
    calls = []
    def counted(value, *args, **kwargs):
        calls.append(1)
        return value
    monkeypatch.setattr(main, "_redact_string_with_patterns", counted)
    monkeypatch.setattr(main, "_snapshot_redaction_state", lambda: ((), False))
    long_field = "header " + "x" * 5000
    raw = {"loc": [long_field] * 16, "type": long_field, "msg": long_field,
           "ctx": {"pattern": long_field}}
    details = main._sanitize_validation_errors([raw] * 50)
    assert details and not calls
    assert "header" not in str(details)
    ticks = iter([0.0, 0.0, 0.0, 2.0])
    monkeypatch.setattr(main, "time", SimpleNamespace(monotonic=lambda: next(ticks, 2.0)))
    details = main._sanitize_validation_errors([{"loc": ["body", "field"], "msg": "private"}] * 50)
    assert "private" not in str(details)
    assert len(calls) <= 2


def test_validation_nested_legacy_keys_and_filenames():
    suffix = "{***REDACTED***}"
    first, second = "X_HELP" + suffix, "X_TEST" + suffix
    for raw in (first, "Bearer " + "z" * 4040 + " X_HELP" + "{" + "x" * 100):
        assert "X_HELP" not in main._redact_and_cap_validation_text(raw, 128)
    clean = _scrub_evidence_structure({first: 1, second: 2}, custom_regex=PATTERN,
                                      compiled_rx=re.compile(PATTERN), has_nonliteral_prebrace=True)
    assert sorted(clean.values()) == [1, 2]
    assert "X_HELP" not in str(clean) and "X_TEST" not in str(clean)
    ch = Challenge(title="case " + first, slug="case-x-help-redacted", flag_format_regex=PATTERN)
    for include in (False, True):
        assert "x-help" not in _build_report_filename(ch, include_flag=include)


def test_legacy_rows_are_scrubbed_on_read(app):
    prefix = "X_TEST"
    masked = prefix + "{***REDACTED***}"
    raw = prefix + chr(123) + "DEMO" + chr(125)
    clear_custom_flag_regexes()
    try:
        with app.state.session_factory() as db:
            user = db.scalar(select(User).where(User.role == "admin"))
            ch = Challenge(created_by=user.id, title=raw, slug="x-test-demo",
                           flag_format_regex=PATTERN, description=masked, event_name=raw)
            db.add(ch)
            db.flush()
            file = ChallengeFile(challenge_id=ch.id, original_filename=masked,
                                 sha256="a"*64, md5="a"*32, sha1="a"*40, size_bytes=1,
                                 detected_mime="text/plain", storage_relpath="unused",
                                 magic_description=raw)
            db.add(file)
            db.flush()
            old_name = prefix + "_REDACTED__archive.txt"
            run = AnalysisRun(challenge_id=ch.id, file_id=file.id, summary_json={"label": masked},
                              suggested_categories_json=[{"name": raw}])
            run.results.append(AnalysisResult(section="metadata", title=masked,
                                              payload_json={"name": old_name, raw: [masked]}))
            db.add(run)
            job = Job(tool_id="file", challenge_id=ch.id, file_id=file.id, stdout_preview=masked,
                      stderr_preview=raw, error_message=masked, equivalent_cli="file " + raw,
                      params_json={"options": [raw, {masked: 1}]})
            job.artifacts.append(JobArtifact(
                challenge_id=ch.id, name=old_name,
                artifact_type="stdout", sha256="b" * 64, size_bytes=1, storage_relpath="unused",
            ))
            db.add_all([job, TimelineEvent(challenge_id=ch.id, event_type="check",
                                            summary=f"Analyzed '{old_name}' with {masked}",
                                            details_json={"description": raw, "filename": old_name}),
                        AuditLog(action="check", metadata_json={"description": masked, "file": old_name})])
            db.commit()
            job_view = _serialize_jobs(db, [job])[0]
            views = [serialize_challenge(db, ch), list_challenge_files(ch.id, user, db),
                     job_view, list_timeline(ch.id, 10, user, db),
                     get_latest_analysis(ch.id, file.id, user, db),
                     list_audit_events(10, 0, None, None, None, None, None, user, db)]
            for view in views:
                assert prefix not in str(view)
                assert "x-test-demo" not in str(view)
            assert ch.title == raw and file.magic_description == raw
            assert "***REDACTED***" in job_view.file_name
            assert job_view.artifacts[0].name.endswith("archive.txt")
            assert job.params_json["options"][0] == raw
            assert job.artifacts[0].name.startswith(prefix)
            assert run.results[0].payload_json["name"] == old_name
    finally:
        clear_custom_flag_regexes()
