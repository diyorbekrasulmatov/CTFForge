"""Phase 8 Batch R0.3 security & functional regression tests.

Covers:
- H11-NEW-01: Custom flag registry reference-state consistency, recoverable errors,
  concurrent reader/writer safety, and non-sticky ``_LOG_REDACTION_DEGRADED`` healing.
- H11-NEW-02: Multi-flush owner/caller role-demotion & promotion consistency across
  ORM flushes, Core SQL updates, rollbacks, commits, expired instances, and separate sessions.
- H11-NEW-03 (+ H11-NEW-04 preservation): Pre-conversion Pillow ``img.info`` entry-count
  and aggregate-size bounds, non-string/nested metadata safety, and suspicious key redaction.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import io
import json
import logging
from pathlib import Path
import threading
import uuid
import warnings

from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient
from PIL import Image, PngImagePlugin
import pytest
from sqlalchemy import select, update

from app.core.logging import (
    MAX_ACTIVE_CUSTOM_FLAG_PATTERNS,
    MAX_ACTIVE_CUSTOM_FLAG_PATTERNS_PER_USER,
    MAX_LEGACY_OVERQUOTA_REDACT_PATTERNS,
    _CHALLENGE_PATTERNS,
    _CUSTOM_FLAG_PATTERNS,
    _DEGRADED_LOG_REDACTION_NOTICE,
    _GLOBAL_OVERFLOW_CIDS,
    _LEGACY_CHALLENGE_PATTERNS,
    _LEGACY_OVERQUOTA_PATTERNS,
    _LEGACY_PATTERN_CHALLENGES,
    _LEGACY_PATTERN_COMPILED,
    _PENDING_RESERVATIONS,
    CustomFlagPatternCapacityError,
    JsonFormatter,
    _redact_string,
    _redact_string_with_patterns,
    clear_custom_flag_regexes,
    get_legacy_overquota_redaction_count,
    get_registered_challenge_pattern_map_size,
    get_registered_custom_flag_pattern_count,
    get_registered_user_pattern_count,
    is_log_redaction_degraded,
    reconcile_custom_flag_regexes,
    register_custom_flag_regex,
    reserve_custom_flag_pattern_capacity,
    scrub_sensitive_data,
    unregister_custom_flag_regex,
)
from app.db.base import Base
from app.db.models import Challenge, User
from app.db.session import build_engine, build_session_factory
from app.services.challenges import get_challenge_or_404, is_challenge_owner_admin
from engines.file_analyzer.analyzer import (
    MAX_PILLOW_METADATA_AGGREGATE_CHARS,
    MAX_PILLOW_METADATA_ENTRIES,
    MAX_PILLOW_METADATA_VALUE_CHARS,
    _REDACTED_METADATA_KEY,
    _sanitize_pillow_info_dict,
    analyze_file_blob,
    extract_metadata,
)
from engines.flags import compile_safe_flag_regex, extract_custom_literal_prefixes


# ==============================================================================
# GROUP A — H11-NEW-01: Custom Flag Registry Lifecycle & Degraded Recovery
# ==============================================================================


def test_h11_new_01_registry_crud_isolation_and_repeated_cycles() -> None:
    """Scenarios 1-10: Register, redact, update, remove, isolate multiple challenges, and cycle."""
    fmt = JsonFormatter()
    clear_custom_flag_regexes()
    try:
        # 1-2. Register a new custom regex and redact matching text.
        register_custom_flag_regex(r"R03A\{[A-Z0-9_]+\}", challenge_id="ch-1", owner_id="u-1")
        assert get_registered_custom_flag_pattern_count() == 1
        assert "[REDACTED]" in _redact_string("found R03A{SECRET_ONE} here")
        assert "SECRET_ONE" not in _redact_string("found R03A{SECRET_ONE} here")

        # 3-5. Update the same challenge's regex: old regex stops matching, new regex takes effect.
        register_custom_flag_regex(r"R03B\{[A-Z0-9_]+\}", challenge_id="ch-1", owner_id="u-1")
        assert get_registered_custom_flag_pattern_count() == 1
        assert "R03A{OLD_TOKEN}" in _redact_string("keep R03A{OLD_TOKEN}")
        assert "NEW_TOKEN" not in _redact_string("hide R03B{NEW_TOKEN}")

        # 6-9. Register multiple challenges with distinct regexes; unregister one without affecting others.
        register_custom_flag_regex(r"R03C\{[A-Z0-9_]+\}", challenge_id="ch-2", owner_id="u-1")
        register_custom_flag_regex(r"R03D\{[A-Z0-9_]+\}", challenge_id="ch-3", owner_id="u-2")
        assert get_registered_custom_flag_pattern_count() == 3

        unregister_custom_flag_regex("ch-1")
        assert get_registered_custom_flag_pattern_count() == 2
        assert "R03B{AFTER_RM}" in _redact_string("visible R03B{AFTER_RM}")
        assert "STILL_C" not in _redact_string("secret R03C{STILL_C}")
        assert "STILL_D" not in fmt.format(
            logging.LogRecord("ctfforge", logging.INFO, "t.py", 1, "secret R03D{STILL_D}", (), None)
        )

        # 10. Repeated registration/update/removal cycles leave zero orphan references.
        for step in range(25):
            cid = f"cycle-{step % 4}"
            register_custom_flag_regex(
                f"CYC{step:02d}_[0-9A-F]{{6}}",
                challenge_id=cid,
                owner_id="u-cycle",
            )
            if step % 2 == 1:
                unregister_custom_flag_regex(cid)

        for rem in range(4):
            unregister_custom_flag_regex(f"cycle-{rem}")
        unregister_custom_flag_regex("ch-2")
        unregister_custom_flag_regex("ch-3")

        assert get_registered_custom_flag_pattern_count() == 0
        assert get_registered_challenge_pattern_map_size() == 0
        assert get_legacy_overquota_redaction_count() == 0
        assert is_log_redaction_degraded() is False
    finally:
        clear_custom_flag_regexes()


def test_h11_new_01_recoverable_errors_rollback_and_degraded_healing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Scenarios 11, 12, 15 & degraded healing: Recoverable errors, rollback, dual-map fix, and non-sticky recovery."""
    import engines.flags as flags_mod

    clear_custom_flag_regexes()
    try:
        # Baseline valid challenge regex
        register_custom_flag_regex(r"KEEPME\{[0-9A-F]{6}\}", challenge_id="keep-1", owner_id="u-1")

        # 11a. Simulated transient exception during regex compilation does not corrupt state or disable redaction
        orig_compile = flags_mod.compile_safe_flag_regex

        def _boom_once(_pat: str | None):  # type: ignore[no-untyped-def]
            raise RuntimeError("simulated transient compiler failure")

        monkeypatch.setattr(flags_mod, "compile_safe_flag_regex", _boom_once)
        with pytest.raises(RuntimeError, match="simulated transient compiler failure"):
            register_custom_flag_regex(r"TRANSIENT\{[0-9]{4}\}", challenge_id="keep-1", owner_id="u-1")
        monkeypatch.setattr(flags_mod, "compile_safe_flag_regex", orig_compile)

        assert is_log_redaction_degraded() is False
        assert "AABBCC" not in _redact_string("still protected KEEPME{AABBCC}")

        # 11b. Invalid regex update under enforce_limit=True does not wipe existing valid pattern on keep-1
        register_custom_flag_regex(r"(unclosed[regex", challenge_id="keep-1", owner_id="u-1", enforce_limit=True)
        assert "DDEEFF" not in _redact_string("still protected KEEPME{DDEEFF}")

        # 11c. Transient exception inside pattern .sub() fails closed for that call without sticky global latch
        class _BrokenPattern:
            def sub(self, _repl: str, _val: str) -> str:
                raise RuntimeError("corrupt regex engine call")

        broken_out = _redact_string_with_patterns(
            "raw_sensitive_payload_12345",
            (_BrokenPattern(),),  # type: ignore[arg-type]
            degraded=False,
        )
        assert broken_out == _DEGRADED_LOG_REDACTION_NOTICE
        assert "raw_sensitive_payload_12345" not in broken_out
        assert is_log_redaction_degraded() is False

        # 12. Subsequent valid registration succeeds cleanly after recoverable capacity & compiler errors
        for i in range(MAX_ACTIVE_CUSTOM_FLAG_PATTERNS_PER_USER - 1):
            register_custom_flag_regex(
                f"U1CAP{i:02d}_[0-9]{{4}}",
                challenge_id=f"u1-{i}",
                owner_id="u-1",
            )
        with pytest.raises(CustomFlagPatternCapacityError):
            register_custom_flag_regex("U1OVER_[0-9]{4}", challenge_id="u1-over", owner_id="u-1")
        assert is_log_redaction_degraded() is False
        unregister_custom_flag_regex("u1-0")
        register_custom_flag_regex("U1RECOVER_[0-9]{4}", challenge_id="u1-over", owner_id="u-1")
        assert "9876" not in _redact_string("recovered U1RECOVER_9876")

        # Dual-map reference-state fix: transitioning an active cid to over-quota under enforce_limit=False
        register_custom_flag_regex("U2ACT_[0-9]{4}", challenge_id="c-move", owner_id="u-2")
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            register_custom_flag_regex(
                "U1LEG_[0-9]{4}",
                challenge_id="c-move",
                owner_id="u-1",
                is_admin=False,
                enforce_limit=False,
            )
        assert _CHALLENGE_PATTERNS.get("c-move") is None
        assert _LEGACY_CHALLENGE_PATTERNS.get("c-move") == "U1LEG_[0-9]{4}"
        assert "U2ACT_1111" in _redact_string("old U2ACT_1111")
        assert "2222" not in _redact_string("new U1LEG_2222")

        # Non-sticky _LOG_REDACTION_DEGRADED healing (Global 64 overflow -> unregister overflow OR free active slot)
        clear_custom_flag_regexes()
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            for idx in range(MAX_ACTIVE_CUSTOM_FLAG_PATTERNS):
                register_custom_flag_regex(
                    f"GLB{idx:02d}_[0-9A-F]{{4}}",
                    challenge_id=f"g-{idx}",
                    owner_id="adm",
                    is_admin=True,
                )
            register_custom_flag_regex(
                "GLB65_[0-9A-F]{4}",
                challenge_id="g-65",
                owner_id="adm",
                is_admin=True,
                enforce_limit=False,
            )
        assert is_log_redaction_degraded() is True
        assert _redact_string("hello world") == _DEGRADED_LOG_REDACTION_NOTICE

        # Unregistering g-65 heals degraded mode immediately
        unregister_custom_flag_regex("g-65")
        assert is_log_redaction_degraded() is False
        assert _redact_string("hello world") == "hello world"
        assert "CAFE" not in _redact_string("active GLB01_CAFE")

        # Re-trigger degraded mode with g-65, then free g-0 -> g-65 heals into active coverage!
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            register_custom_flag_regex(
                "GLB65_[0-9A-F]{4}",
                challenge_id="g-65",
                owner_id="adm",
                is_admin=True,
                enforce_limit=False,
            )
        assert is_log_redaction_degraded() is True
        unregister_custom_flag_regex("g-0")
        assert is_log_redaction_degraded() is False
        assert len(_GLOBAL_OVERFLOW_CIDS) == 0
        assert "BEEF" not in _redact_string("promoted GLB65_BEEF")
        assert "normal log" in _redact_string("normal log")

        # Non-sticky healing on Legacy 32/32 overflow & active->legacy eviction at full fallback pool
        clear_custom_flag_regexes()
        rows_leg: list[tuple[object, ...]] = [
            (f"ma-{i}", f"MA{i:02d}_[0-9]{{4}}", "memA", False)
            for i in range(MAX_ACTIVE_CUSTOM_FLAG_PATTERNS_PER_USER)
        ]
        for k in range(MAX_LEGACY_OVERQUOTA_REDACT_PATTERNS):
            rows_leg.append((f"ml-{k}", f"ML{k:02d}_[0-9]{{4}}", "memA", False))
        rows_leg.append(("mb-shared", "SHARX_[0-9]{4}", "memB", False))
        rows_leg.append(("ma-shared-leg", "SHARX_[0-9]{4}", "memA", False))
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            reconcile_custom_flag_regexes(rows_leg)
        assert is_log_redaction_degraded() is False

        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            unregister_custom_flag_regex("mb-shared")
        # Legacy pool is 32/32 so SHARX cannot fit yet -> degraded=True, but compiled regex is preserved!
        assert is_log_redaction_degraded() is True
        assert "SHARX_[0-9]{4}" in _LEGACY_PATTERN_COMPILED
        assert "SHARX_[0-9]{4}" in _LEGACY_PATTERN_CHALLENGES

        # Freeing one legacy slot promotes SHARX_[0-9]{4} into _LEGACY_OVERQUOTA_PATTERNS and heals degraded!
        unregister_custom_flag_regex("ml-0")
        assert is_log_redaction_degraded() is False
        assert "SHARX_[0-9]{4}" in _LEGACY_OVERQUOTA_PATTERNS
        assert "4321" not in _redact_string("healed SHARX_4321")

        # 15. SQLAlchemy transaction rollback leaves registry and reservations completely clean
        clear_custom_flag_regexes()
        eng = build_engine("sqlite:///:memory:")
        Base.metadata.create_all(eng)
        sf = build_session_factory(eng)
        try:
            with sf() as db:
                u = User(username="rb_u", email="rb@x.test", password_hash="x", role="member")
                db.add(u)
                db.commit()
                uid = u.id

            register_custom_flag_regex("BASE_[0-9]{4}", challenge_id="base-cid", owner_id=uid)
            with sf() as db:
                rkey = "res-rollback-test"
                reserve_custom_flag_pattern_capacity(rkey, "RBNEW_[0-9]{4}", owner_id=uid, is_admin=False)
                db.info["_flag_regex_reservation_key"] = rkey
                ch = Challenge(
                    title="RbCh",
                    slug="rb-ch",
                    category="misc",
                    difficulty="easy",
                    flag_format_regex="RBNEW_[0-9]{4}",
                    status="new",
                    created_by=uid,
                )
                db.add(ch)
                db.flush()
                db.rollback()

            assert len(_PENDING_RESERVATIONS) == 0
            assert get_registered_custom_flag_pattern_count() == 1
            assert "RBNEW_1234" in _redact_string("rolled back RBNEW_1234")
            assert "9999" not in _redact_string("intact BASE_9999")
        finally:
            eng.dispose()
    finally:
        clear_custom_flag_regexes()


def test_h11_new_01_concurrent_readers_and_writers_preserve_unrelated_patterns() -> None:
    """Scenarios 13-14: Concurrent reads during rapid registry mutations never drop unrelated regexes or raise."""
    clear_custom_flag_regexes()
    try:
        # Pin an unrelated pattern that MUST stay active throughout all concurrent mutations
        pinned_cid = "pinned-anchor"
        register_custom_flag_regex(r"ANCHOR\{[0-9A-F]{6}\}", challenge_id=pinned_cid, owner_id="anchor-owner")

        errors: list[BaseException] = []
        stop_evt = threading.Event()

        def _writer(worker_idx: int) -> None:
            try:
                cid = f"worker-{worker_idx}"
                owner = f"owner-{worker_idx}"
                for i in range(60):
                    register_custom_flag_regex(
                        f"W{worker_idx}_{i % 5}_\\{{[A-Z0-9]+\\}}",
                        challenge_id=cid,
                        owner_id=owner,
                    )
                    if i % 4 == 3:
                        unregister_custom_flag_regex(cid)
                unregister_custom_flag_regex(cid)
            except BaseException as exc:  # pragma: no cover
                errors.append(exc)

        def _reader() -> None:
            fmt = JsonFormatter()
            try:
                while not stop_evt.is_set():
                    out = _redact_string("check ANCHOR{CAFE01} and CTF{DEFAULT_SECRET}")
                    if "CAFE01" in out or "DEFAULT_SECRET" in out:
                        errors.append(AssertionError(f"Unredacted token leaked: {out}"))
                        return
                    rec = logging.LogRecord(
                        "ctfforge", logging.INFO, "t.py", 1, "msg ANCHOR{BEEF99}", (), None
                    )
                    formatted = fmt.format(rec)
                    if "BEEF99" in formatted:
                        errors.append(AssertionError(f"Formatter leaked token: {formatted}"))
                        return
                    scrubbed = scrub_sensitive_data({"nested": ["ANCHOR{DEAD11}"]})
                    if "DEAD11" in json.dumps(scrubbed):
                        errors.append(AssertionError(f"Scrubber leaked token: {scrubbed}"))
                        return
            except BaseException as exc:  # pragma: no cover
                errors.append(exc)

        with ThreadPoolExecutor(max_workers=8) as pool:
            reader_futs = [pool.submit(_reader) for _ in range(4)]
            writer_futs = [pool.submit(_writer, w) for w in range(4)]
            for wf in writer_futs:
                wf.result(timeout=15)
            stop_evt.set()
            for rf in reader_futs:
                rf.result(timeout=15)

        assert errors == []
        assert is_log_redaction_degraded() is False
        assert get_registered_custom_flag_pattern_count() == 1
        assert "FACE88" not in _redact_string("still active ANCHOR{FACE88}")
        assert r"ANCHOR\{[0-9A-F]{6}\}" in _CUSTOM_FLAG_PATTERNS
    finally:
        clear_custom_flag_regexes()


# ==============================================================================
# GROUP B — H11-NEW-02: Multi-Flush Role-Cache & Ownership Consistency
# ==============================================================================


def test_h11_new_02_multi_flush_demotion_promotion_flips_owner_and_sessions(
    tmp_path: Path,
) -> None:
    """Scenarios 1-15: Multi-flush demotion, promotion, multiple flips, owner change, rollback, commit, expired ORM, and session isolation."""
    eng = build_engine(f"sqlite:///{tmp_path / 'r03_h11_new_02.db'}")
    Base.metadata.create_all(eng)
    sf = build_session_factory(eng)
    clear_custom_flag_regexes()
    try:
        # Scenarios 1-6 & 11 & 14: Admin creates/flushes 17 challenges -> demoted to member -> flushed again in same session
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with sf() as db:
                actor = User(username="u_role", email="ur@x.test", password_hash="x", role="admin")
                peer = User(username="u_peer", email="up@x.test", password_hash="x", role="member")
                db.add_all([actor, peer])
                db.flush()

                peer_ch = Challenge(
                    title="PeerOnly",
                    slug="peer-only",
                    category="web",
                    difficulty="easy",
                    flag_format_regex="PEER_[0-9]{4}",
                    status="new",
                    created_by=peer.id,
                )
                db.add(peer_ch)
                own_chs: list[Challenge] = []
                for idx in range(MAX_ACTIVE_CUSTOM_FLAG_PATTERNS_PER_USER + 1):  # 17 challenges
                    ch = Challenge(
                        title=f"DemCh{idx}",
                        slug=f"dem-ch-{idx}",
                        category="misc",
                        difficulty="easy",
                        flag_format_regex=f"DEM{idx:02d}_[0-9]{{4}}",
                        status="new",
                        created_by=actor.id,
                    )
                    db.add(ch)
                    own_chs.append(ch)
                db.flush()  # Flush 1 while actor.role == "admin"
                own_cids = [c.id for c in own_chs]

                # Before demotion: admin override permits accessing peer_ch, pending entries mark is_admin=True
                assert is_challenge_owner_admin(db, actor.id) is True
                assert get_challenge_or_404(db, peer_ch.id, actor).id == peer_ch.id
                pending_f1 = db.info["_pending_flag_regex_ops"]
                assert pending_f1[str(own_cids[0])][3] is True

                # Demote actor to member and flush again in the SAME session
                actor.role = "member"
                db.flush()  # Flush 2

                # Pending ops immediately reflect False; non-owned challenge now raises 403; own challenge still allowed
                assert is_challenge_owner_admin(db, actor.id) is False
                assert db.info["_pending_flag_regex_ops"][str(own_cids[0])][3] is False
                with pytest.raises(HTTPException) as exc_info:
                    get_challenge_or_404(db, peer_ch.id, actor)
                assert exc_info.value.status_code == 403
                assert get_challenge_or_404(db, own_cids[0], actor).id == own_cids[0]

                # Scenario 13: Separate session BEFORE commit still sees nothing / remains isolated
                with sf() as db_other:
                    assert db_other.get(User, actor.id) is None

                db.commit()
                actor_id = actor.id
                peer_id = peer.id
                peer_cid = peer_ch.id

        # Commit respected demoted role: 16 active patterns (NOT 17!), 1 in redaction-only fallback, peer=1
        assert get_registered_user_pattern_count(actor_id) == MAX_ACTIVE_CUSTOM_FLAG_PATTERNS_PER_USER
        assert get_registered_user_pattern_count(peer_id) == 1
        assert get_legacy_overquota_redaction_count() == 1

        # Scenario 8 & 10: Multiple role flips in one transaction + rollback restores prior state
        clear_custom_flag_regexes()
        with sf() as db:
            u = db.get(User, actor_id)
            p_ch = db.get(Challenge, peer_cid)
            assert u is not None and p_ch is not None
            assert u.role == "member"

            ch_flip = Challenge(
                title="FlipCh",
                slug="flip-ch",
                category="crypto",
                difficulty="easy",
                flag_format_regex="FLIP_[0-9]{4}",
                status="new",
                created_by=u.id,
            )
            db.add(ch_flip)
            db.flush()
            assert db.info["_pending_flag_regex_ops"][str(ch_flip.id)][3] is False

            # Flip 1: member -> admin
            u.role = "admin"
            db.flush()
            assert is_challenge_owner_admin(db, u.id) is True
            assert db.info["_pending_flag_regex_ops"][str(ch_flip.id)][3] is True
            assert get_challenge_or_404(db, peer_cid, u).id == peer_cid

            # Flip 2: admin -> member (via Core SQL UPDATE to test DML sync too!)
            db.execute(update(User).where(User.id == u.id).values(role="member"))
            db.flush()
            assert is_challenge_owner_admin(db, u.id) is False
            assert db.info["_pending_flag_regex_ops"][str(ch_flip.id)][3] is False
            with pytest.raises(HTTPException) as exc_dml:
                get_challenge_or_404(db, peer_cid, u)
            assert exc_dml.value.status_code == 403

            # Flip 3: member -> admin, then rollback!
            db.refresh(u)
            u.role = "admin"
            db.flush()
            assert is_challenge_owner_admin(db, u.id) is True
            db.rollback()

        # After rollback, user is still "member" in a fresh session and FLIP_[0-9]{4} was not registered
        with sf() as db_verify:
            u_after_rb = db_verify.get(User, actor_id)
            assert u_after_rb is not None and u_after_rb.role == "member"
            assert is_challenge_owner_admin(db_verify, actor_id) is False
            with pytest.raises(HTTPException):
                get_challenge_or_404(db_verify, peer_cid, u_after_rb)
        assert "FLIP_1234" in _redact_string("not committed FLIP_1234")

        # Scenario 7 & 12: Member promoted to admin across flushes + expired ORM instances
        clear_custom_flag_regexes()
        with sf() as db:
            u = db.get(User, actor_id)
            assert u is not None
            new_18 = Challenge(
                title="PromCh18",
                slug="prom-ch-18",
                category="misc",
                difficulty="easy",
                flag_format_regex="PROM18_[0-9]{4}",
                status="new",
                created_by=u.id,
            )
            db.add(new_18)
            db.flush()
            assert db.info["_pending_flag_regex_ops"][str(new_18.id)][3] is False

            u.role = "admin"
            db.flush()
            db.expire(u)  # Scenario 12: Expired ORM instance
            assert is_challenge_owner_admin(db, u.id) is True
            assert get_challenge_or_404(db, peer_cid, u).id == peer_cid
            assert db.info["_pending_flag_regex_ops"][str(new_18.id)][3] is True
            db.commit()

        # Reconcile full DB now that actor committed as admin: all 18 actor challenges + 1 peer = 19 active, 0 legacy!
        with sf() as db:
            rows = db.execute(
                select(Challenge.id, Challenge.flag_format_regex, Challenge.created_by, User.role == "admin")
                .outerjoin(User, User.id == Challenge.created_by)
                .where(Challenge.status != "archived", Challenge.flag_format_regex.is_not(None))
            ).all()
        assert reconcile_custom_flag_regexes(rows) == 19
        assert get_legacy_overquota_redaction_count() == 0

        # Scenario 9: Challenge owner change across multiple flushes (admin owner -> member owner at 16 cap)
        clear_custom_flag_regexes()
        for k in range(MAX_ACTIVE_CUSTOM_FLAG_PATTERNS_PER_USER):
            register_custom_flag_regex(
                f"PCAP{k:02d}_[0-9]{{4}}",
                challenge_id=f"pcap-{k}",
                owner_id=peer_id,
                is_admin=False,
            )
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with sf() as db:
                adm_u = db.get(User, actor_id)
                mem_p = db.get(User, peer_id)
                assert adm_u is not None and mem_p is not None
                ch_xfer = Challenge(
                    title="TransferOwner",
                    slug="transfer-owner",
                    category="misc",
                    difficulty="easy",
                    flag_format_regex="XFER_[0-9]{4}",
                    status="new",
                    created_by=adm_u.id,
                )
                db.add(ch_xfer)
                db.flush()  # Flush 1: owned by admin (is_admin=True)
                assert db.info["_pending_flag_regex_ops"][str(ch_xfer.id)][2] == str(adm_u.id)
                assert db.info["_pending_flag_regex_ops"][str(ch_xfer.id)][3] is True

                ch_xfer.created_by = mem_p.id
                db.flush()  # Flush 2: transferred to member at 16/16 cap (is_admin=False)
                assert db.info["_pending_flag_regex_ops"][str(ch_xfer.id)][2] == str(mem_p.id)
                assert db.info["_pending_flag_regex_ops"][str(ch_xfer.id)][3] is False
                db.commit()

        assert get_registered_user_pattern_count(peer_id) == MAX_ACTIVE_CUSTOM_FLAG_PATTERNS_PER_USER
        assert get_legacy_overquota_redaction_count() == 1
        assert "7777" not in _redact_string("transferred XFER_7777")
    finally:
        clear_custom_flag_regexes()
        eng.dispose()


def test_h11_new_02_api_admin_override_and_role_demotion_across_sessions(
    app: FastAPI,
    admin_client: tuple[TestClient, str],
    member_client: tuple[TestClient, str],
) -> None:
    """Scenario 15: End-to-end API member/admin ownership and demotion enforcement."""
    cli_adm, csrf_adm = admin_client
    cli_mem, csrf_mem = member_client
    hdrs_adm = {"X-CSRF-Token": csrf_adm}
    hdrs_mem = {"X-CSRF-Token": csrf_mem}

    # Member creates private challenge; admin can view it via admin override
    r_ch = cli_mem.post(
        "/api/v1/challenges",
        json={"title": "MemberOwnedR03", "category": "web"},
        headers=hdrs_mem,
    )
    assert r_ch.status_code == 201
    mem_cid = r_ch.json()["id"]
    assert cli_adm.get(f"/api/v1/challenges/{mem_cid}").status_code == 200

    # Create a second admin user, verify override, then demote via admin API and verify 403
    r_u2 = cli_adm.post(
        "/api/v1/users",
        json={
            "username": "temp_admin_r03",
            "email": "temp_admin_r03@ctfforge.local",
            "password": "TempAdminPass123!",
            "role": "admin",
        },
        headers=hdrs_adm,
    )
    assert r_u2.status_code == 201
    u2_id = r_u2.json()["id"]

    with TestClient(app) as cli_u2:
        r_login = cli_u2.post(
            "/api/v1/auth/login",
            json={"username": "temp_admin_r03", "password": "TempAdminPass123!"},
        )
        assert r_login.status_code == 200
        assert cli_u2.get(f"/api/v1/challenges/{mem_cid}").status_code == 200

        # Demote temp_admin_r03 -> member in a separate DB session and verify live 403 enforcement
        with app.state.session_factory() as db_demote:
            u2_row = db_demote.get(User, uuid.UUID(u2_id))
            assert u2_row is not None
            u2_row.role = "member"
            db_demote.flush()
            db_demote.commit()

        assert cli_u2.get(f"/api/v1/challenges/{mem_cid}").status_code == 403


# ==============================================================================
# GROUP C — H11-NEW-03 (+ H11-NEW-04): Pillow Metadata Bounds & Key Redaction
# ==============================================================================


def _save_png_with_text(path: Path, entries: list[tuple[str, str]]) -> None:
    im = Image.new("RGB", (8, 6), (20, 40, 60))
    pnginfo = PngImagePlugin.PngInfo()
    for k, v in entries:
        pnginfo.add_text(k, v)
    im.save(path, format="PNG", pnginfo=pnginfo)


def test_h11_new_03_normal_png_jpeg_and_malformed_images(tmp_path: Path) -> None:
    """Scenarios 1, 2, 15, 16: Normal PNG/JPEG metadata, non-metadata sections intact, and malformed image safety."""
    # 1. Normal PNG metadata
    png_path = tmp_path / "normal.png"
    _save_png_with_text(png_path, [("Author", "Alice"), ("Software", "CTFForgeTest")])
    rep_png = analyze_file_blob(png_path, "normal.png", workdir_base=None, run_external_tools=False)
    # 15. Expected non-metadata sections remain intact
    for sec in ("hashes", "type_info", "entropy", "strings", "embedded", "notables", "suggestions"):
        assert sec in rep_png
    pil_png = rep_png["metadata"]["pillow"]
    assert pil_png["format"] == "PNG"
    assert pil_png["width"] == 8 and pil_png["height"] == 6
    assert pil_png["info"]["Author"] == "Alice"
    assert pil_png["info"]["Software"] == "CTFForgeTest"
    assert pil_png["info_truncated"] is False
    assert pil_png["info_omitted_count"] == 0
    assert rep_png["metadata"]["pillow_warning"] is None

    # 2. Normal JPEG metadata (includes tuple dpi=(72, 72) and bytes comment)
    jpg_path = tmp_path / "normal.jpg"
    im_jpg = Image.new("RGB", (12, 10), (100, 120, 140))
    im_jpg.save(jpg_path, format="JPEG", dpi=(72, 72), comment=b"benign jpeg comment")
    meta_jpg = extract_metadata(jpg_path, "jpeg", None, False)
    assert meta_jpg["pillow"] is not None
    assert meta_jpg["pillow"]["format"] == "JPEG"
    assert meta_jpg["pillow"]["info"]["comment"] == "benign jpeg comment"
    assert meta_jpg["pillow"]["info_truncated"] is False

    # 16. Malformed / truncated PNG bytes handled safely without crashing
    bad_png = tmp_path / "corrupt.png"
    bad_png.write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDRtruncated_garbage")
    rep_bad = analyze_file_blob(bad_png, "corrupt.png", workdir_base=None, run_external_tools=False)
    assert rep_bad["metadata"]["pillow"] is None
    assert rep_bad["hashes"]["size_bytes"] == len(bad_png.read_bytes())
    assert rep_bad["type_info"]["detected_kind"] == "png"


def test_h11_new_03_exact_and_over_count_and_aggregate_size_bounds(tmp_path: Path) -> None:
    """Scenarios 3, 4, 5, 6, 7, 8: Exact vs +1 entry count (64 vs 65), exact vs +1 aggregate size (16384 vs 16385), and large values."""
    # 3. Exactly-at-limit metadata count (64 entries)
    exact_64_path = tmp_path / "exact_64.png"
    _save_png_with_text(
        exact_64_path,
        [(f"Key{i:02d}", f"val_{i:02d}") for i in range(MAX_PILLOW_METADATA_ENTRIES)],
    )
    meta_64 = extract_metadata(exact_64_path, "png", None, False)
    assert len(meta_64["pillow"]["info"]) == MAX_PILLOW_METADATA_ENTRIES
    assert meta_64["pillow"]["info_truncated"] is False
    assert meta_64["pillow"]["info_omitted_count"] == 0
    assert meta_64["pillow_warning"] is None

    # 4. One entry over the count limit (65 entries)
    over_65_path = tmp_path / "over_65.png"
    _save_png_with_text(
        over_65_path,
        [(f"Key{i:02d}", f"val_{i:02d}") for i in range(MAX_PILLOW_METADATA_ENTRIES + 1)],
    )
    meta_65 = extract_metadata(over_65_path, "png", None, False)
    assert len(meta_65["pillow"]["info"]) == MAX_PILLOW_METADATA_ENTRIES
    assert "Key64" not in meta_65["pillow"]["info"]
    assert meta_65["pillow"]["info_truncated"] is True
    assert meta_65["pillow"]["info_omitted_count"] == 1
    assert meta_65["pillow_warning"] is not None
    assert "truncated" in meta_65["pillow_warning"]

    # Prove bounds apply BEFORE converting trailing entries: entry #66 holds a bomb bytes subclass
    class _ExplodingBytes(bytes):
        def decode(self, *args: object, **kwargs: object) -> str:  # pragma: no cover
            raise AssertionError("Trailing entry past MAX_PILLOW_METADATA_ENTRIES was decoded!")

    raw_66: dict[object, object] = {
        f"K{i:02d}": "ok" for i in range(MAX_PILLOW_METADATA_ENTRIES)
    }
    raw_66["K64"] = "triggers_count_stop"
    raw_66["K65_BOMB"] = _ExplodingBytes(b"must_never_decode")
    s66, t66, om66, _ = _sanitize_pillow_info_dict(
        raw_66,
        resolved_custom=None,
        custom_literal_prefixes=(),
        collect_flags_fn=lambda _: None,
        suspicious_norm_keys=set(),
        verified_safe_custom_keys=set(),
    )
    assert len(s66) == MAX_PILLOW_METADATA_ENTRIES
    assert t66 is True and om66 == 2

    # 5. Exactly-at-limit aggregate size (16,384 chars across 56 entries < 64 count limit)
    # 55 entries * (len("KeyAA")=5 + 290=295) = 16,225 chars; 56th entry: len("KeyZZ")=5 + 154 = 159 -> 16,225 + 159 = 16,384!
    alpha_pairs = [f"Key{chr(65 + (i // 26))}{chr(65 + (i % 26))}" for i in range(56)]
    exact_agg_entries = [(alpha_pairs[i], "A" * 290) for i in range(55)]
    exact_agg_entries.append((alpha_pairs[55], "B" * 154))
    assert sum(len(k) + len(v) for k, v in exact_agg_entries) == MAX_PILLOW_METADATA_AGGREGATE_CHARS

    exact_agg_path = tmp_path / "exact_agg.png"
    _save_png_with_text(exact_agg_path, exact_agg_entries)
    meta_agg_ok = extract_metadata(exact_agg_path, "png", None, False)
    assert len(meta_agg_ok["pillow"]["info"]) == 56
    assert (
        sum(len(k) + len(v) for k, v in meta_agg_ok["pillow"]["info"].items())
        == MAX_PILLOW_METADATA_AGGREGATE_CHARS
    )
    assert meta_agg_ok["pillow"]["info_truncated"] is False
    assert meta_agg_ok["pillow"]["info_omitted_count"] == 0
    assert meta_agg_ok["pillow_warning"] is None

    # 6. Aggregate size just over the limit (16,385 chars = +1 char)
    over_agg_entries = [(alpha_pairs[i], "A" * 290) for i in range(55)]
    over_agg_entries.append((alpha_pairs[55], "B" * 155))  # 16,385 chars total
    over_agg_path = tmp_path / "over_agg.png"
    _save_png_with_text(over_agg_path, over_agg_entries)
    meta_agg_over = extract_metadata(over_agg_path, "png", None, False)
    assert len(meta_agg_over["pillow"]["info"]) == 55
    assert (
        sum(len(k) + len(v) for k, v in meta_agg_over["pillow"]["info"].items())
        <= MAX_PILLOW_METADATA_AGGREGATE_CHARS
    )
    assert meta_agg_over["pillow"]["info_truncated"] is True
    assert meta_agg_over["pillow"]["info_omitted_count"] == 1
    assert meta_agg_over["pillow_warning"] is not None

    # 7 & 8. Oversized individual value (>65KB bytes & str) + multiple large values stay bounded
    # Also verify >65KB bytes slices BEFORE .decode() by placing raw bytes with tracked slice!
    huge_single_bytes = b"X" * 70_000
    huge_multi_bytes = b"Header line CTF{HIDDEN_IN_65K}\n" + (b"Y" * 70_000)
    raw_large: dict[object, object] = {
        "SingleOversizedBytes": huge_single_bytes,
        "MultiOversizedBytes": huge_multi_bytes,
    }
    for j in range(60):
        raw_large[f"LargeVal{chr(65 + (j // 26))}{chr(65 + (j % 26))}"] = "Z" * 2000

    found_flags: list[str] = []
    s_large, t_large, _, _ = _sanitize_pillow_info_dict(
        raw_large,
        resolved_custom=None,
        custom_literal_prefixes=(),
        collect_flags_fn=found_flags.append,
        suspicious_norm_keys=set(),
        verified_safe_custom_keys=set(),
    )
    assert "omitted" in s_large["SingleOversizedBytes"]
    assert "CTF{***REDACTED***}" in s_large["MultiOversizedBytes"]
    assert "HIDDEN_IN_65K" not in json.dumps(s_large)
    assert all(len(v) <= MAX_PILLOW_METADATA_VALUE_CHARS for v in s_large.values())
    assert sum(len(k) + len(v) for k, v in s_large.items()) <= MAX_PILLOW_METADATA_AGGREGATE_CHARS
    assert t_large is True


def test_h11_new_03_non_string_nested_and_h11_new_04_key_value_redaction(
    app: FastAPI,
    member_client: tuple[TestClient, str],
    tmp_path: Path,
) -> None:
    """Scenarios 9-14: Non-string keys/values, nested dicts/lists, default/custom flag keys & values, and H11-NEW-04 preservation."""

    class _NeverStringify:
        def __str__(self) -> str:
            raise AssertionError("__str__ must never be invoked on arbitrary metadata objects")

        def __repr__(self) -> str:
            raise AssertionError("__repr__ must never be invoked on arbitrary metadata objects")

    custom_rx = r"R03CUST\{[A-Za-z0-9_]+\}"
    comp_rx = compile_safe_flag_regex(custom_rx)
    prefixes = extract_custom_literal_prefixes(custom_rx)
    vault_cands: list[str] = []

    # 9 & 10: Non-string keys/values (bytes, int, float, bool, 5000-digit int, arbitrary object) + nested dict/list
    huge_5000_digit_int = 10**5000
    synthetic_info: dict[object, object] = {
        b"Author": b"BytesAuthor",
        101: 42,
        "Gamma": 2.2,
        "Interlace": True,
        "HugeInt": huge_5000_digit_int,
        _NeverStringify(): "must_skip_without_str",
        "UnsupportedObj": _NeverStringify(),
        "TupleSkipped": (72, 72),
        "NestedStruct": {
            "Creator": "Bob",
            "CTF{NESTED_DEF_KEY}": "v1",
            "R03CUST{NESTED_CUST_KEY}": ["safe_item", "R03CUST{NESTED_VAL_SECRET}"],
            "OpaqueLeaf": _NeverStringify(),
            "Deep": [[[[["depth_capped"]]]]],
        },
        # 11, 12, 13, 14: Default & custom flag markers in keys and values
        "CTF{TOP_DEFAULT_KEY_SECRET}": "benign_val_1",
        "R03CUST{TOP_CUSTOM_KEY_SECRET}": "benign_val_2",
        "Comment": "Contains CTF{TOP_VAL_DEFAULT} and R03CUST{TOP_VAL_CUSTOM}",
    }

    safe_info, truncated, omitted, _ = _sanitize_pillow_info_dict(
        synthetic_info,
        resolved_custom=comp_rx,
        custom_literal_prefixes=prefixes,
        collect_flags_fn=lambda t: vault_cands.append(t),
        suspicious_norm_keys=set(),
        verified_safe_custom_keys=set(),
    )
    assert truncated is False and omitted == 0
    serialized = json.dumps(safe_info)

    # Zero flag secrets or hostile object strings leaked anywhere
    for secret in (
        "NESTED_DEF_KEY",
        "NESTED_CUST_KEY",
        "NESTED_VAL_SECRET",
        "TOP_DEFAULT_KEY_SECRET",
        "TOP_CUSTOM_KEY_SECRET",
        "TOP_VAL_DEFAULT",
        "TOP_VAL_CUSTOM",
        "must_skip_without_str",
    ):
        assert secret not in serialized

    assert safe_info["Author"] == "BytesAuthor"
    assert safe_info["Gamma"] == "2.2"
    assert safe_info["Interlace"] == "true"
    assert "omitted" in safe_info["HugeInt"]
    assert "TupleSkipped" not in safe_info
    assert "UnsupportedObj" not in safe_info
    assert _REDACTED_METADATA_KEY in safe_info
    assert "CTF{***REDACTED***}" in safe_info["Comment"]
    assert "***REDACTED***" in safe_info["Comment"]
    assert "[REDACTED_METADATA_KEY]" in safe_info["NestedStruct"]

    # End-to-end API upload & analysis check preserving H11-NEW-04 + H11-NEW-03 together
    cli, csrf = member_client
    hdrs = {"X-CSRF-Token": csrf}
    ch_id = cli.post(
        "/api/v1/challenges",
        json={"title": "R03PillowApiCheck", "category": "forensics", "flag_format_regex": custom_rx},
        headers=hdrs,
    ).json()["id"]

    api_png = tmp_path / "api_r03.png"
    entries = [
        ("Author", "Eve"),
        ("CTF{API_KEY_DEF_99}", "v_def"),
        ("R03CUST{API_KEY_CUST_88}", "R03CUST{API_VAL_CUST_77}"),
    ]
    for extra_i in range(70):
        entries.append((f"BulkKey{extra_i:02d}", f"payload_{extra_i:02d}"))
    _save_png_with_text(api_png, entries)

    up = cli.post(
        f"/api/v1/challenges/{ch_id}/files",
        files={"file": ("api_r03.png", api_png.read_bytes(), "image/png")},
        headers=hdrs,
    )
    assert up.status_code == 201
    fid = up.json()["id"]

    an = cli.get(f"/api/v1/challenges/{ch_id}/files/{fid}/analysis")
    assert an.status_code == 200
    body_str = json.dumps(an.json())
    for forbidden in ("API_KEY_DEF_99", "API_KEY_CUST_88", "API_VAL_CUST_77"):
        assert forbidden not in body_str

    meta_payload = next(
        r["payload_json"] for r in an.json()["results"] if r["section"] == "metadata"
    )
    pil = meta_payload["pillow"]
    assert len(pil["info"]) == MAX_PILLOW_METADATA_ENTRIES
    assert pil["info_truncated"] is True
    assert pil["info_omitted_count"] >= 9
    assert pil["info"]["Author"] == "Eve"
    assert _REDACTED_METADATA_KEY in pil["info"]
    assert meta_payload["pillow_warning"] is not None
