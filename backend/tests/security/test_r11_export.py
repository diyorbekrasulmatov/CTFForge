"""Isolated report confidentiality checks. No HTTP requests or external tools."""

from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from sqlalchemy import select

from app.api.v1 import findings
from app.db.models import Challenge, ChallengeFile, Job, JobArtifact, TimelineEvent, User
from app.reports import generator
from app.reports.generator import build_challenge_markdown
from app.schemas.findings import ReportExportRequest
from app.services.challenges import add_encrypted_flag, make_unique_slug
from engines.flags import validate_safe_flag_regex


@pytest.fixture
def report(app):
    with app.state.session_factory() as db:
        user = db.scalar(select(User).where(User.role == "admin"))
        challenge = Challenge(created_by=user.id, title="Practice", slug="practice", status="solved")
        db.add(challenge)
        db.flush()
        yield db, user, challenge, app.state.vault_cipher


def _confirm(report, value):
    db, _, challenge, cipher = report
    row, _ = add_encrypted_flag(
        db, cipher=cipher, challenge=challenge, raw_value=value,
        status_val="confirmed", source_type="manual",
    )
    return row


@pytest.mark.parametrize("length", [1, 2, 3, 7])
def test_confirmed_values_excluded_from_body_filename_and_default_title(report, length):
    db, user, ch, cipher = report
    value = "zxyuvwx"[:length]
    _confirm(report, value)
    ch.title = "Practice " + value
    ch.slug = make_unique_slug(db, ch.title)
    db.flush()
    result = findings.export_challenge_report(
        ch.id, ReportExportRequest(lessons_learned="Memo " + value), None, user, db, cipher,
    )
    assert value not in result.filename
    assert value not in result.markdown
    assert "Memo " in result.markdown
    assert value not in findings.get_writeup(ch.id, user, db, cipher)["default_title"]


def test_opt_in_is_body_only_and_filename_checks_normalized_spelling(report, monkeypatch):
    db, user, ch, cipher = report
    value = "Synthetic_Example"
    _confirm(report, value)
    ch.title = "Practice " + value
    ch.slug = make_unique_slug(db, ch.title)
    db.commit()
    monkeypatch.setattr(findings, "get_write_context", lambda *a: SimpleNamespace(user=user))
    response = findings.export_challenge_report(
        ch.id, ReportExportRequest(include_flag=True), SimpleNamespace(client=None), user, db, cipher,
    )
    assert value in response.markdown
    assert value.lower().replace("_", "-") not in response.filename
    assert ch.title.endswith(value)


@pytest.mark.parametrize("include", [False, True])
@pytest.mark.parametrize("spelling", ["original", "normalized", "truncated"])
def test_report_filename_checks_whole_confirmation_before_masking(report, monkeypatch, include, spelling):
    db, user, ch, cipher = report
    words = ("Cedar", "Meadow", "Birch")
    value = " ".join(words)
    _confirm(report, value)
    ch.flag_format_regex = validate_safe_flag_regex(words[1]).pattern
    title = {
        "original": "Practice " + value,
        "normalized": "Practice CEDAR__Meadow.BIRCH",
        "truncated": "a" * 71 + " Cedar.Meadow-Birch",
    }[spelling]
    ch.title = title
    ch.slug = make_unique_slug(db, title)
    db.commit()
    monkeypatch.setattr(findings, "get_write_context", lambda *a: SimpleNamespace(user=user))
    response = findings.export_challenge_report(
        ch.id, ReportExportRequest(include_flag=include), SimpleNamespace(client=None), user, db, cipher,
    )
    assert response.filename == "challenge-report.md"
    assert (value in response.markdown) is include
    if spelling == "original" and not include:
        default_title = findings.get_writeup(ch.id, user, db, cipher)["default_title"]
        for word in words:
            assert word not in response.markdown and word not in default_title
    assert ch.title == title


def test_report_filename_preserves_completely_masked_slug_but_checks_other_occurrences():
    ch = Challenge(title="Practice Meadow", slug="practice-meadow", flag_format_regex="Meadow")
    for include in (False, True):
        assert findings._build_report_filename(
            ch, include_flag=include, confirmed=("Meadow",),
        ) == "practice-redacted-report.md"
    ch.title += " meadow"
    assert findings._build_report_filename(
        ch, include_flag=False, confirmed=("Meadow",),
    ) == "challenge-report.md"


def test_report_filename_checks_overlapping_occurrences_and_expanded_lowercase():
    # The second occurrence starts inside the first match and extends beyond it.
    ch = Challenge(title="Practice ababa", slug="practice-ababa", flag_format_regex="aba")
    assert findings._build_report_filename(
        ch, include_flag=False, confirmed=("aba",),
    ) == "challenge-report.md"
    # Lowercasing dotted I expands the prefix before the masked words.
    ch.title = "\u0130 Meadow Meadow"
    ch.flag_format_regex = "Meadow"
    assert findings._build_report_filename(
        ch, include_flag=False, confirmed=("Meadow",),
    ) == "i-redacted-redacted-report.md"


def test_report_filename_checks_persisted_unique_suffix_without_discarding_clean_names():
    ch = Challenge(title="Practice", slug="practice-10203040")
    assert findings._build_report_filename(
        ch, include_flag=False, confirmed=("unrelated",),
    ) == "practice-10203040-report.md"
    assert findings._build_report_filename(
        ch, include_flag=False, confirmed=("10203040",),
    ) == "challenge-report.md"


def test_report_filename_checks_transformed_title_before_persisted_slug_cutoff():
    ch = Challenge(title="a" * 169 + " Cedar_Meadow_Birch")
    ch.slug = "a" * 169 + "-cedar-mead"
    assert findings._build_report_filename(
        ch, include_flag=False, confirmed=("Cedar Meadow Birch",),
    ) == "challenge-report.md"


def test_unreadable_confirmation_blocks_both_exports_and_withholds_default_title(report):
    db, user, ch, cipher = report
    row = _confirm(report, ch.title)
    row.value_encrypted = "invalid"
    db.flush()
    for include in (False, True):
        with pytest.raises(HTTPException) as error:
            findings.export_challenge_report(
                ch.id, ReportExportRequest(include_flag=include), None, user, db, cipher,
            )
        assert error.value.status_code == 409
        assert ch.title not in error.value.detail
        with pytest.raises(HTTPException) as error:
            findings.export_solved_reports(None, include, user, db, cipher)
        assert error.value.status_code == 409
    assert ch.title not in findings.get_writeup(ch.id, user, db, cipher)["default_title"]


def test_overlapping_confirmations_and_custom_rule_are_scrubbed_together(report):
    db, _, ch, cipher = report
    ch.flag_format_regex = r"alpha[0-9]{3}"
    ch.description = "Example alpha234delta. Plain prose."
    _confirm(report, "234de")
    _confirm(report, "delta")
    db.flush()
    md = build_challenge_markdown(db, challenge=ch, cipher=cipher)
    assert "alpha" not in md and "delta" not in md
    assert "Plain prose." in md


def test_unconfirmed_pattern_and_clean_title_keep_expected_metadata(report):
    db, user, ch, cipher = report
    ch.flag_format_regex = r"alpha[0-9]{3}"
    ch.title = "Notes alpha234"
    db.flush()
    assert "alpha234" not in findings.get_writeup(ch.id, user, db, cipher)["default_title"]
    ch.title = "Practice"
    _confirm(report, "unrelated")
    db.flush()
    response = findings.export_challenge_report(ch.id, ReportExportRequest(), None, user, db, cipher)
    assert response.filename == "practice-report.md"
    assert findings.get_writeup(ch.id, user, db, cipher)["default_title"] == "Practice — Writeup"


def test_long_title_is_checked_before_slug_truncation(report):
    db, user, ch, cipher = report
    value = "syntheticexample"
    _confirm(report, value)
    ch.title = "a" * 169 + " " + value
    ch.slug = make_unique_slug(db, ch.title)
    db.flush()
    response = findings.export_challenge_report(ch.id, ReportExportRequest(), None, user, db, cipher)
    assert value[:8] not in response.filename


def test_limits_withhold_dense_fields_and_reject_unchecked_confirmations(report, monkeypatch):
    db, user, ch, cipher = report
    _confirm(report, "z")
    guard = generator.ReportRedactor(db, ch, cipher)
    assert guard.redact("z" * 5000) == "***REDACTED***"
    guard._remaining_scan = 1
    assert guard.redact("untested") == "***REDACTED***"
    monkeypatch.setattr(generator, "_MAX_CONFIRMED", 1)
    _confirm(report, "another")
    with pytest.raises(HTTPException) as error:
        findings.export_challenge_report(ch.id, ReportExportRequest(), None, user, db, cipher)
    assert error.value.status_code == 409


def test_default_report_rechecks_legacy_filenames_and_stored_mask(report):
    db, _, ch, cipher = report
    old_name = "X_TEST_REDACTED__artifact.bin"
    row = _confirm(report, "syntheticexample")
    row.value_masked = "X_OLD_REDACTED"
    common = dict(challenge_id=ch.id, sha256="a" * 64, storage_relpath="unused", size_bytes=1)
    source = ChallengeFile(
        **common, original_filename=old_name, md5="a" * 32,
        sha1="a" * 40, detected_mime="application/octet-stream",
    )
    job = Job(challenge_id=ch.id, tool_id="file")
    db.add_all([source, job])
    db.flush()
    db.add(JobArtifact(**common, job_id=job.id, artifact_type="output", name=old_name))
    db.add(TimelineEvent(challenge_id=ch.id, event_type="file.uploaded", summary=f"Uploaded '{old_name}'"))
    db.flush()
    safe = build_challenge_markdown(db, challenge=ch, cipher=cipher)
    assert "X_TEST" not in safe and "X_OLD" not in safe
    assert safe.count("artifact.bin") == 3
    explicit = build_challenge_markdown(db, challenge=ch, cipher=cipher, include_flag=True)
    assert explicit.count(old_name) == 3
    assert source.original_filename == old_name and row.value_masked == "X_OLD_REDACTED"
