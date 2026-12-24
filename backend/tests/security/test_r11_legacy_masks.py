"""Synthetic legacy filenames and previously vaulted candidates under the current policy."""

from types import SimpleNamespace

import pytest
from sqlalchemy import select

from app.core.logging import clear_custom_flag_regexes
from app.db.models import Challenge, ChallengeFile, Flag, User
from app.services import forensics
from app.services.challenges import add_encrypted_flag
from app.uploads.storage import build_safe_attachment_headers, redact_artifact_filename


_RULE = r"X_[A-Z]{4}\{[A-Z]+\}"


@pytest.mark.parametrize("rule", [None, _RULE])
@pytest.mark.parametrize("suffix", ["__artifact.bin", "_.txt", ".txt", ""])
def test_legacy_filename_display_and_download(rule, suffix):
    old = "X_TEST_REDACTED" + suffix
    name = redact_artifact_filename(old, custom_regex=rule)
    assert name == "REDACTED" + suffix
    assert redact_artifact_filename(name, custom_regex=rule) == name
    headers = build_safe_attachment_headers(old, custom_regex=rule)
    assert "X_TEST" not in headers["Content-Disposition"]
    assert redact_artifact_filename("scan_2026.txt", custom_regex=rule) == "scan_2026.txt"


@pytest.mark.parametrize("separator", ["/", "\\"])
def test_sensitive_match_precedes_path_normalization(separator):
    raw = "CTF" + chr(123) + "part" + separator + "hidden" + chr(125) + ".txt"
    assert "hidden" not in redact_artifact_filename(raw)
    assert "hidden" not in build_safe_attachment_headers(raw)["Content-Disposition"]


@pytest.mark.parametrize("promote", [False, True])
def test_forensics_deduplicated_candidate_uses_current_mask(app, monkeypatch, promote):
    """Exercise both service paths without invoking tools or publishing a new blob."""
    clear_custom_flag_regexes()
    try:
        request = SimpleNamespace(app=app, client=None)
        factory = app.state.session_factory
        candidate = "X_TEST" + chr(123) + "DEMO" + chr(125)
        old_mask = "X_TEST" + "{***REDACTED***}"
        with factory() as db:
            owner = db.scalar(select(User).where(User.role == "member"))
            ch = Challenge(title="case", slug="case", created_by=owner.id, flag_format_regex=_RULE)
            db.add(ch)
            db.flush()
            fields = dict(challenge_id=ch.id, md5="a"*32, sha1="a"*40, size_bytes=1,
                          detected_mime="text/plain", storage_relpath="unused")
            source = ChallengeFile(original_filename="X_TEST_REDACTED__item.bin", sha256="a"*64, **fields)
            db.add(source)
            db.flush()
            db.add(ChallengeFile(original_filename="child.txt", sha256="b"*64, parent_file_id=source.id,
                                 is_extracted_child=True, **fields))
            row, created = add_encrypted_flag(
                db, cipher=app.state.vault_cipher, challenge=ch, raw_value=candidate,
                status_val="candidate", source_type="lab",
            )
            assert created
            row.value_masked = old_mask
            db.commit()
        monkeypatch.setattr(forensics, "get_auth_context", lambda *_: SimpleNamespace(user=owner))
        monkeypatch.setattr(forensics, "resolve_blob_path", lambda root, _: root)
        target = forensics.resolve_forensics_target(request, challenge_id=ch.id, file_id=source.id)
        args = dict(target=target, action="forensics.test", raw_flag_candidates=[candidate, candidate])
        if promote:
            child = forensics.PendingChildBlob(
                archive_entry="child.txt", sanitized_filename="child.txt", scrubbed_bytes=b"x",
                sha256="b"*64, md5="a"*32, sha1="a"*40, detected_mime="text/plain",
                magic_description="text", redacted_flag_spans=0,
            )
            records, _, masks = forensics.promote_scrubbed_children_to_challenge(
                request, children=[child], summary_prefix="test", **args,
            )
            assert records[0]["already_promoted"]
        else:
            masks = forensics.record_forensics_inspection(request, summary="test", **args)
        assert masks == ["***REDACTED***"]
        assert "X_TEST" not in target.original_filename
        with factory() as db:
            assert db.scalars(select(Flag.value_masked)).all() == [old_mask]
            assert db.get(ChallengeFile, source.id).original_filename == source.original_filename
    finally:
        clear_custom_flag_regexes()
