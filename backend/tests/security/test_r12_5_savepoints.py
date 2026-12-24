"""Verify SQL and process-local registry visibility at nested transaction boundaries."""

from __future__ import annotations

import pytest
from sqlalchemy import update

from app.core import logging as registry
from app.db.models import Challenge

_RULE = r"CASE_[0-9]{3}"


@pytest.fixture
def factory(app):
    registry.clear_custom_flag_regexes()
    try:
        yield app.state.session_factory
    finally:
        registry.clear_custom_flag_regexes()


@pytest.mark.parametrize("core", [False, True])
def test_inner_rollback_keeps_outer_registration(factory, core):
    with factory() as db:
        ch = Challenge(title="outer", slug="outer", flag_format_regex=_RULE)
        db.add(ch)
        db.flush()
        cid = ch.id  # Nested rollback expires ORM state even with expire_on_commit=False.
        with db.begin_nested() as savepoint:
            if core:
                db.execute(update(Challenge).where(Challenge.id == ch.id).values(status="archived"))
            else:
                ch.status = "archived"
                db.flush()
            savepoint.rollback()
        assert not registry.registered_challenge_ids()
        db.commit()

    with factory() as check:
        assert check.get(Challenge, cid).status == "new"
        assert set(registry.registered_challenge_ids()) == {cid}


@pytest.mark.parametrize("keep", [False, True])
def test_first_statement_savepoint_waits_for_outer_commit(factory, keep):
    with factory() as db:
        with db.begin_nested():
            ch = Challenge(title="nested", slug="nested", flag_format_regex=_RULE)
            db.add(ch)
            db.flush()
            cid = ch.id
        assert not registry.registered_challenge_ids()
        with factory() as reader:
            assert reader.get(Challenge, cid) is None
        if keep:
            db.commit()
        else:
            db.rollback()
    with factory() as check:
        assert (check.get(Challenge, cid) is not None) == keep
        assert (cid in registry.registered_challenge_ids()) == keep


def test_close_releases_uncommitted_reservation_and_pending_ids(factory, monkeypatch):
    released = []
    original = registry.release_custom_flag_pattern_reservation

    def release(key):
        released.append(key)
        original(key)

    monkeypatch.setattr("app.db.session.release_custom_flag_pattern_reservation", release)
    db = factory()
    try:
        ch = Challenge(title="closed", slug="closed", flag_format_regex=_RULE)
        db.add(ch)
        db.flush()
        registry.reserve_custom_flag_pattern_capacity("temporary", _RULE, challenge_id=ch.id)
        db.info["_flag_regex_reservation_key"] = "temporary"
        db.close()
        assert not db.info.get("_pending_flag_regex_ops")
        assert not db.info.get("_flag_regex_reservation_key")
        assert released == ["temporary"]
        assert not registry.registered_challenge_ids()
        with db.begin():
            assert db.get(Challenge, ch.id) is None
        assert not registry.registered_challenge_ids()
    finally:
        db.close()
