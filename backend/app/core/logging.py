"""Structured JSON logging with automatic secret and flag redaction.

Note on multi-process behavior: custom challenge flag regex registrations are kept in a
process-local in-memory registry synced with committed DB changes and reconciled on app
startup; separate worker OS processes do not share mutations without explicit DB/worker sync.
"""

from __future__ import annotations

import json
import logging
import re
import threading
import uuid
import warnings
from collections.abc import Iterable
from datetime import datetime, timezone
from typing import Any

_SENSITIVE_KEY_FRAGMENTS = (
    "password",
    "secret",
    "token",
    "api_key",
    "apikey",
    "flag",
    "authorization",
    "cookie",
    "encryption_key",
    "private_key",
    "fernet",
)

_VALUE_REDACT_PATTERNS = [
    re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._\-]+"),
    re.compile(r"\bgAAAAA[A-Za-z0-9_\-]{20,}=*\b"),
    re.compile(
        r"(?:CTF|FLAG|HTB|THM|picoCTF|21F|DUCTF|CSAW|UIUCTF)\{[^{\r\n\}]{3,160}\}",
        re.IGNORECASE,
    ),
]

_CUSTOM_FLAG_LOCK = threading.Lock()
_CUSTOM_FLAG_PATTERNS: dict[str, re.Pattern[str]] = {}
_CHALLENGE_PATTERNS: dict[str, str] = {}
_CHALLENGE_OWNERS: dict[str, str | None] = {}
# Maps pattern -> insertion-ordered dict of active challenge IDs (first key is primary sponsor).
_PATTERN_CHALLENGES: dict[str, dict[str, None]] = {}
_UNSCOPED_PATTERNS: dict[str, None] = {}
# Bounded redaction-only fallback pool for persisted over-quota legacy/ORM challenge patterns.
_LEGACY_OVERQUOTA_PATTERNS: dict[str, re.Pattern[str]] = {}
_LEGACY_CHALLENGE_PATTERNS: dict[str, str] = {}
_LEGACY_PATTERN_CHALLENGES: dict[str, dict[str, None]] = {}
_LEGACY_PATTERN_COMPILED: dict[str, re.Pattern[str]] = {}
# Bounded tracking of persisted global-capacity overflow challenges so degraded state heals cleanly.
_GLOBAL_OVERFLOW_CIDS: dict[str, tuple[str, re.Pattern[str], str | None, bool]] = {}
_UNTRACKED_OVERFLOW_LATCH: bool = False
_LOG_REDACTION_DEGRADED: bool = False
# reservation_key -> (challenge_id_or_None, pattern, owner_id_or_None, is_admin)
_PENDING_RESERVATIONS: dict[str, tuple[str | None, str, str | None, bool]] = {}
MAX_ACTIVE_CUSTOM_FLAG_PATTERNS = 64
MAX_ACTIVE_CUSTOM_FLAG_PATTERNS_PER_USER = 16
MAX_LEGACY_OVERQUOTA_REDACT_PATTERNS = 32
_MAX_TRACKED_LEGACY_CIDS = 512
_MAX_TRACKED_OVERFLOW_CIDS = 256
_OWNERLESS_BUCKET = "__ownerless__"
_DEGRADED_LOG_REDACTION_NOTICE = "[REDACTED: custom flag redaction capacity exceeded]"
_MAX_UNSCOPED_PATTERNS = 8
_MAX_LOG_REDACT_CHARS = 65_536
_LOG_TRUNCATED_NOTICE = "[truncated at log redaction limit]"
_MAX_STRUCT_DEPTH = 32
_MAX_STRUCT_NODES = 50_000
_STRUCT_LIMIT_NOTICE = "[structure truncated at safety limit]"


class CustomFlagPatternCapacityError(ValueError):
    """Raised when registering another distinct active challenge regex exceeds capacity."""


def _quota_bucket(owner_key: str | None) -> str:
    """Map ownerless challenges into a shared non-admin cap bucket (fail closed)."""
    return owner_key if owner_key is not None else _OWNERLESS_BUCKET


def _evict_legacy_if_unreferenced_locked(pattern: str | None) -> None:
    if not pattern:
        return
    if _LEGACY_PATTERN_CHALLENGES.get(pattern):
        return
    _LEGACY_OVERQUOTA_PATTERNS.pop(pattern, None)
    _LEGACY_PATTERN_COMPILED.pop(pattern, None)


def _unregister_legacy_cid_locked(cid: str) -> None:
    old_pat = _LEGACY_CHALLENGE_PATTERNS.pop(cid, None)
    if not old_pat:
        return
    cids = _LEGACY_PATTERN_CHALLENGES.get(old_pat)
    if cids is not None:
        cids.pop(cid, None)
        if not cids:
            _LEGACY_PATTERN_CHALLENGES.pop(old_pat, None)
    _evict_legacy_if_unreferenced_locked(old_pat)


def _is_legacy_cid_covered_locked(cid: str, cleaned: str) -> bool:
    """Return True when a legacy challenge reference is already tracked and actively/fallback covered."""
    return bool(
        _LEGACY_CHALLENGE_PATTERNS.get(cid) == cleaned
        and cid in _LEGACY_PATTERN_CHALLENGES.get(cleaned, {})
        and (cleaned in _CUSTOM_FLAG_PATTERNS or cleaned in _LEGACY_OVERQUOTA_PATTERNS)
    )


def _unregister_active_only_cid_locked(cid: str) -> bool:
    old_pat = _CHALLENGE_PATTERNS.pop(cid, None)
    _CHALLENGE_OWNERS.pop(cid, None)
    if not old_pat:
        return False
    owners = _PATTERN_CHALLENGES.get(old_pat)
    if owners is not None:
        owners.pop(cid, None)
        if not owners:
            _PATTERN_CHALLENGES.pop(old_pat, None)
    return _evict_if_unreferenced_locked(old_pat)


def _record_global_overflow_cid_locked(
    cid: str,
    cleaned: str,
    compiled: re.Pattern[str],
    owner_key: str | None,
    is_admin: bool,
) -> None:
    global _UNTRACKED_OVERFLOW_LATCH
    _unregister_legacy_cid_locked(cid)
    _unregister_active_only_cid_locked(cid)
    if cid in _GLOBAL_OVERFLOW_CIDS or len(_GLOBAL_OVERFLOW_CIDS) < _MAX_TRACKED_OVERFLOW_CIDS:
        _GLOBAL_OVERFLOW_CIDS[cid] = (cleaned, compiled, owner_key, is_admin)
    else:
        _UNTRACKED_OVERFLOW_LATCH = True


def _register_legacy_redaction_locked(
    cid: str,
    cleaned: str,
    compiled: re.Pattern[str],
) -> bool:
    """Track persisted over-quota references and maintain a disjoint bounded redaction-only pool.

    Always records ``cid`` in ``_LEGACY_CHALLENGE_PATTERNS`` / ``_LEGACY_PATTERN_CHALLENGES`` even when
    ``cleaned`` currently lives in ``_CUSTOM_FLAG_PATTERNS``, so archiving the final active holder
    promotes (or fails closed on) ``cleaned`` safely without losing redaction coverage or double-counting.
    """
    global _UNTRACKED_OVERFLOW_LATCH
    _GLOBAL_OVERFLOW_CIDS.pop(cid, None)
    _unregister_active_only_cid_locked(cid)
    if _is_legacy_cid_covered_locked(cid, cleaned):
        _LEGACY_PATTERN_COMPILED.setdefault(cleaned, compiled)
        if cleaned in _CUSTOM_FLAG_PATTERNS:
            _LEGACY_OVERQUOTA_PATTERNS.pop(cleaned, None)
        return True
    old_leg = _LEGACY_CHALLENGE_PATTERNS.get(cid)
    if old_leg and old_leg != cleaned:
        _unregister_legacy_cid_locked(cid)
    if (
        cid not in _LEGACY_CHALLENGE_PATTERNS
        and len(_LEGACY_CHALLENGE_PATTERNS) >= _MAX_TRACKED_LEGACY_CIDS
    ):
        _UNTRACKED_OVERFLOW_LATCH = True
        return False
    _LEGACY_CHALLENGE_PATTERNS[cid] = cleaned
    _LEGACY_PATTERN_CHALLENGES.setdefault(cleaned, {})[cid] = None
    _LEGACY_PATTERN_COMPILED[cleaned] = _LEGACY_PATTERN_COMPILED.get(cleaned) or compiled
    if cleaned in _CUSTOM_FLAG_PATTERNS:
        _LEGACY_OVERQUOTA_PATTERNS.pop(cleaned, None)
        return True
    if cleaned in _LEGACY_OVERQUOTA_PATTERNS:
        return True
    if len(_LEGACY_OVERQUOTA_PATTERNS) >= MAX_LEGACY_OVERQUOTA_REDACT_PATTERNS:
        return False
    _LEGACY_OVERQUOTA_PATTERNS[cleaned] = _LEGACY_PATTERN_COMPILED[cleaned]
    return True


def _emit_safe_capacity_warning(msg: str) -> None:
    """Emit a metadata-free warning (no regex, flag, title, or secret values)."""
    warnings.warn(msg, RuntimeWarning, stacklevel=3)
    logging.getLogger("ctfforge").warning(msg, extra={"_ctfforge_safe_notice": True})


def _evict_if_unreferenced_locked(pattern: str | None) -> bool:
    """Evict an unreferenced active pattern or transition it to legacy redaction if legacy-referenced.

    Returns True when a legacy-referenced pattern could not fit into the bounded fallback pool.
    """
    if not pattern:
        return False
    if _PATTERN_CHALLENGES.get(pattern) or pattern in _UNSCOPED_PATTERNS:
        return False
    compiled = _CUSTOM_FLAG_PATTERNS.pop(pattern, None)
    if _LEGACY_PATTERN_CHALLENGES.get(pattern):
        comp_to_keep = compiled or _LEGACY_PATTERN_COMPILED.get(pattern)
        if comp_to_keep is not None:
            _LEGACY_PATTERN_COMPILED[pattern] = comp_to_keep
        if pattern not in _LEGACY_OVERQUOTA_PATTERNS:
            if (
                comp_to_keep is not None
                and len(_LEGACY_OVERQUOTA_PATTERNS) < MAX_LEGACY_OVERQUOTA_REDACT_PATTERNS
            ):
                _LEGACY_OVERQUOTA_PATTERNS[pattern] = comp_to_keep
                return False
            return True
    return False


def _unregister_cid_locked(cid: str) -> bool:
    _GLOBAL_OVERFLOW_CIDS.pop(cid, None)
    _unregister_legacy_cid_locked(cid)
    return _unregister_active_only_cid_locked(cid)


def _upsert_cid_locked(
    cid: str,
    cleaned: str,
    compiled: re.Pattern[str],
    owner_key: str | None,
) -> bool:
    _GLOBAL_OVERFLOW_CIDS.pop(cid, None)
    _unregister_legacy_cid_locked(cid)
    prev_owner = _CHALLENGE_OWNERS.get(cid)
    effective_owner = owner_key if owner_key is not None else prev_owner
    old_pat = _CHALLENGE_PATTERNS.get(cid)
    if old_pat == cleaned and cid in _PATTERN_CHALLENGES.get(cleaned, {}):
        if effective_owner is not None or cid not in _CHALLENGE_OWNERS:
            _CHALLENGE_OWNERS[cid] = effective_owner
        _CUSTOM_FLAG_PATTERNS.setdefault(cleaned, compiled)
        _LEGACY_OVERQUOTA_PATTERNS.pop(cleaned, None)
        return False
    evict_overflowed = False
    if old_pat:
        evict_overflowed = _unregister_active_only_cid_locked(cid)
    _CHALLENGE_PATTERNS[cid] = cleaned
    _CHALLENGE_OWNERS[cid] = effective_owner
    _PATTERN_CHALLENGES.setdefault(cleaned, {})[cid] = None
    _CUSTOM_FLAG_PATTERNS[cleaned] = _CUSTOM_FLAG_PATTERNS.get(cleaned) or compiled
    # Keep active and legacy compiled dicts disjoint without clearing other challenges' legacy refs.
    _LEGACY_OVERQUOTA_PATTERNS.pop(cleaned, None)
    return evict_overflowed


def _heal_and_recompute_degraded_locked(
    *,
    ignore_reservation_key: str | None = None,
) -> bool:
    """Promote newly coverable overflow/legacy patterns and recompute ``_LOG_REDACTION_DEGRADED``.

    Returns True iff ``_LOG_REDACTION_DEGRADED`` newly transitioned from False to True.
    """
    global _LOG_REDACTION_DEGRADED
    was_degraded = _LOG_REDACTION_DEGRADED

    # 1. Heal any legacy-referenced patterns whose compiled regex can now fit in the fallback pool.
    for pat, cids in list(_LEGACY_PATTERN_CHALLENGES.items()):
        if not cids:
            _LEGACY_PATTERN_CHALLENGES.pop(pat, None)
            _LEGACY_PATTERN_COMPILED.pop(pat, None)
            _LEGACY_OVERQUOTA_PATTERNS.pop(pat, None)
            continue
        if pat in _CUSTOM_FLAG_PATTERNS:
            _LEGACY_OVERQUOTA_PATTERNS.pop(pat, None)
            continue
        if (
            pat not in _LEGACY_OVERQUOTA_PATTERNS
            and len(_LEGACY_OVERQUOTA_PATTERNS) < MAX_LEGACY_OVERQUOTA_REDACT_PATTERNS
        ):
            comp = _LEGACY_PATTERN_COMPILED.get(pat)
            if comp is not None:
                _LEGACY_OVERQUOTA_PATTERNS[pat] = comp

    # 2. Heal any global-overflow challenges if their pattern is now covered or global capacity freed up.
    for ov_cid, (ov_pat, ov_comp, ov_owner, ov_is_admin) in list(_GLOBAL_OVERFLOW_CIDS.items()):
        if ov_pat in _CUSTOM_FLAG_PATTERNS or ov_pat in _LEGACY_OVERQUOTA_PATTERNS:
            _GLOBAL_OVERFLOW_CIDS.pop(ov_cid, None)
            try:
                _check_capacity_locked(
                    ov_pat,
                    owner_key=ov_owner,
                    is_admin=ov_is_admin,
                    replacing_cid=ov_cid,
                    ignore_reservation_key=ignore_reservation_key,
                )
            except CustomFlagPatternCapacityError:
                _register_legacy_redaction_locked(ov_cid, ov_pat, ov_comp)
            else:
                _upsert_cid_locked(ov_cid, ov_pat, ov_comp, ov_owner)
            continue

        global_pats, _ = _projected_active_patterns_and_user_sets_locked(
            replacing_cid=ov_cid,
            ignore_reservation_key=ignore_reservation_key,
        )
        if ov_pat in global_pats or len(global_pats) < MAX_ACTIVE_CUSTOM_FLAG_PATTERNS:
            _GLOBAL_OVERFLOW_CIDS.pop(ov_cid, None)
            try:
                _check_capacity_locked(
                    ov_pat,
                    owner_key=ov_owner,
                    is_admin=ov_is_admin,
                    replacing_cid=ov_cid,
                    ignore_reservation_key=ignore_reservation_key,
                )
            except CustomFlagPatternCapacityError:
                _register_legacy_redaction_locked(ov_cid, ov_pat, ov_comp)
            else:
                _upsert_cid_locked(ov_cid, ov_pat, ov_comp, ov_owner)

    has_uncovered_legacy = any(
        pat not in _CUSTOM_FLAG_PATTERNS and pat not in _LEGACY_OVERQUOTA_PATTERNS
        for pat, cids in _LEGACY_PATTERN_CHALLENGES.items()
        if cids
    )
    _LOG_REDACTION_DEGRADED = bool(
        _UNTRACKED_OVERFLOW_LATCH or _GLOBAL_OVERFLOW_CIDS or has_uncovered_legacy
    )
    return (not was_degraded) and _LOG_REDACTION_DEGRADED


def _projected_active_patterns_and_user_sets_locked(
    *,
    replacing_cid: str | None = None,
    ignore_reservation_key: str | None = None,
) -> tuple[set[str], dict[str, set[str]]]:
    """Compute distinct active/pending patterns globally and per owner bucket."""
    global_patterns: set[str] = set()
    user_patterns: dict[str, set[str]] = {}

    for pat, cid_map in _PATTERN_CHALLENGES.items():
        for cid in cid_map:
            if cid == replacing_cid:
                continue
            global_patterns.add(pat)
            bucket = _quota_bucket(_CHALLENGE_OWNERS.get(cid))
            user_patterns.setdefault(bucket, set()).add(pat)

    # Conservatively include all other uncommitted reservations toward both global and per-user counts.
    for rkey, (_rcid, rpat, rowner, _ris_admin) in _PENDING_RESERVATIONS.items():
        if rkey == ignore_reservation_key or not rpat:
            continue
        global_patterns.add(rpat)
        user_patterns.setdefault(_quota_bucket(rowner), set()).add(rpat)

    return global_patterns, user_patterns


def _check_capacity_locked(
    cleaned: str,
    *,
    owner_key: str | None,
    is_admin: bool,
    replacing_cid: str | None = None,
    ignore_reservation_key: str | None = None,
) -> None:
    global_patterns, user_patterns = _projected_active_patterns_and_user_sets_locked(
        replacing_cid=replacing_cid, ignore_reservation_key=ignore_reservation_key
    )
    if cleaned not in global_patterns and len(global_patterns) >= MAX_ACTIVE_CUSTOM_FLAG_PATTERNS:
        raise CustomFlagPatternCapacityError(
            f"Active custom flag regex capacity ({MAX_ACTIVE_CUSTOM_FLAG_PATTERNS} distinct patterns) reached; archive unused challenges first"
        )
    if not is_admin:
        bucket = _quota_bucket(owner_key)
        owned_set = user_patterns.get(bucket, set())
        if cleaned not in owned_set and len(owned_set) >= MAX_ACTIVE_CUSTOM_FLAG_PATTERNS_PER_USER:
            raise CustomFlagPatternCapacityError(
                f"Per-user active custom flag regex capacity ({MAX_ACTIVE_CUSTOM_FLAG_PATTERNS_PER_USER} distinct patterns) reached; archive unused challenges or reuse one of your active patterns"
            )


def unregister_custom_flag_regex(challenge_id: Any) -> None:
    """Remove a challenge's custom flag regex from global log scrubbing if no longer referenced."""
    if challenge_id is None:
        return
    cid = str(challenge_id)
    with _CUSTOM_FLAG_LOCK:
        evict_overflowed = _unregister_cid_locked(cid)
        newly_degraded = _heal_and_recompute_degraded_locked()
    if evict_overflowed and newly_degraded:
        _emit_safe_capacity_warning(
            "Retaining shared legacy custom flag pattern after active challenge removal exceeded "
            "bounded redaction capacity; fail-closed log redaction engaged."
        )


def clear_custom_flag_regexes() -> None:
    """Clear all globally registered custom flag regexes (for clean test/startup lifecycle)."""
    global _LOG_REDACTION_DEGRADED, _UNTRACKED_OVERFLOW_LATCH
    with _CUSTOM_FLAG_LOCK:
        _CHALLENGE_PATTERNS.clear()
        _CHALLENGE_OWNERS.clear()
        _PATTERN_CHALLENGES.clear()
        _UNSCOPED_PATTERNS.clear()
        _LEGACY_OVERQUOTA_PATTERNS.clear()
        _LEGACY_CHALLENGE_PATTERNS.clear()
        _LEGACY_PATTERN_CHALLENGES.clear()
        _LEGACY_PATTERN_COMPILED.clear()
        _GLOBAL_OVERFLOW_CIDS.clear()
        _UNTRACKED_OVERFLOW_LATCH = False
        _LOG_REDACTION_DEGRADED = False
        _PENDING_RESERVATIONS.clear()
        _CUSTOM_FLAG_PATTERNS.clear()


def registered_challenge_ids() -> list[uuid.UUID]:
    """Return only persistent IDs for rechecking bulk challenge changes."""
    with _CUSTOM_FLAG_LOCK:
        keys = set(_CHALLENGE_PATTERNS) | set(_LEGACY_CHALLENGE_PATTERNS) | set(_GLOBAL_OVERFLOW_CIDS)
    result = []
    for key in keys:
        try:
            result.append(uuid.UUID(key))
        except ValueError:
            continue
    return result


def get_registered_custom_flag_pattern_count() -> int:
    """Return number of distinct custom flag regexes currently active in log redaction."""
    with _CUSTOM_FLAG_LOCK:
        return len(_CUSTOM_FLAG_PATTERNS)


def get_registered_challenge_pattern_map_size() -> int:
    """Return count of tracked challenge-to-pattern entries (for bounded lifecycle checks)."""
    with _CUSTOM_FLAG_LOCK:
        return len(_CHALLENGE_PATTERNS)


def get_registered_user_pattern_count(user_id: Any) -> int:
    """Return count of distinct active custom patterns currently referenced by a user."""
    if user_id is None:
        return 0
    owner_key = str(user_id)
    with _CUSTOM_FLAG_LOCK:
        _global_pats, user_pats = _projected_active_patterns_and_user_sets_locked()
        return len(user_pats.get(owner_key, set()))


def get_legacy_overquota_redaction_count() -> int:
    """Return distinct persisted over-quota patterns currently covered by the bounded redaction fallback pool."""
    with _CUSTOM_FLAG_LOCK:
        return len(_LEGACY_OVERQUOTA_PATTERNS)


def is_log_redaction_degraded() -> bool:
    """Return True when persisted active patterns exceed bounded capacity and fail-closed redaction is active."""
    with _CUSTOM_FLAG_LOCK:
        return _LOG_REDACTION_DEGRADED


def reserve_custom_flag_pattern_capacity(
    reservation_key: str,
    pattern: str | None,
    *,
    challenge_id: Any = None,
    owner_id: Any = None,
    is_admin: bool = False,
) -> None:
    """Check and reserve global + per-user capacity for an active challenge custom regex prior to commit."""
    if not pattern or not pattern.strip():
        release_custom_flag_pattern_reservation(reservation_key)
        return
    cleaned = pattern.strip()
    cid = str(challenge_id) if challenge_id is not None else None
    owner_key = str(owner_id) if owner_id is not None else None
    with _CUSTOM_FLAG_LOCK:
        _check_capacity_locked(
            cleaned,
            owner_key=owner_key,
            is_admin=is_admin,
            replacing_cid=cid,
            ignore_reservation_key=reservation_key,
        )
        _PENDING_RESERVATIONS[reservation_key] = (cid, cleaned, owner_key, is_admin)


def release_custom_flag_pattern_reservation(reservation_key: str) -> None:
    """Release any pre-commit capacity reservation for a challenge transaction."""
    with _CUSTOM_FLAG_LOCK:
        _PENDING_RESERVATIONS.pop(reservation_key, None)


def apply_committed_challenge_regex_ops(
    pending: dict[str, tuple[Any, ...]],
    *,
    reservation_key: str | None = None,
    compiled_cache: dict[str, re.Pattern[str]] | None = None,
) -> None:
    """Atomically register committed challenge regex mutations and release their reservation under one lock."""
    from engines.flags import compile_safe_flag_regex

    reservation_popped = False
    cap_warnings: list[str] = []
    try:
        local_compiled: dict[str, re.Pattern[str] | None] = {}
        if compiled_cache:
            local_compiled.update(compiled_cache)

        normalized_deletes: list[str] = []
        normalized_upserts: list[tuple[str, str, str | None, bool | None]] = []
        for cid, entry in pending.items():
            op = entry[0]
            raw_pat = entry[1] if len(entry) > 1 else None
            raw_owner = entry[2] if len(entry) > 2 else None
            raw_is_admin = entry[3] if len(entry) > 3 else None
            owner_key = str(raw_owner) if raw_owner is not None else None
            entry_is_admin = bool(raw_is_admin) if raw_is_admin is not None else None
            if op == "delete" or not raw_pat or not str(raw_pat).strip():
                normalized_deletes.append(cid)
                continue
            cleaned = str(raw_pat).strip()
            if cleaned not in local_compiled:
                with _CUSTOM_FLAG_LOCK:
                    existing = (
                        _CUSTOM_FLAG_PATTERNS.get(cleaned)
                        or _LEGACY_OVERQUOTA_PATTERNS.get(cleaned)
                        or _LEGACY_PATTERN_COMPILED.get(cleaned)
                    )
                local_compiled[cleaned] = (
                    existing if existing is not None else compile_safe_flag_regex(cleaned)
                )
            if local_compiled[cleaned] is None:
                normalized_deletes.append(cid)
            else:
                normalized_upserts.append((cid, cleaned, owner_key, entry_is_admin))

        with _CUSTOM_FLAG_LOCK:
            res_entry = _PENDING_RESERVATIONS.get(reservation_key) if reservation_key is not None else None
            res_is_admin = bool(res_entry[3]) if res_entry is not None else False
            evict_overflowed = False
            saw_defensive_skip = False
            for cid in normalized_deletes:
                if _unregister_cid_locked(cid):
                    evict_overflowed = True
            for cid, cleaned, owner_key, entry_is_admin in normalized_upserts:
                comp = local_compiled[cleaned]
                if comp is None:
                    if _unregister_cid_locked(cid):
                        evict_overflowed = True
                    continue
                if owner_key is None:
                    # A four-field committed row explicitly represents ON DELETE
                    # SET NULL. Legacy three-field callers may omit the owner.
                    if entry_is_admin is not None:
                        _CHALLENGE_OWNERS.pop(cid, None)
                    effective_is_admin = False
                elif entry_is_admin is not None:
                    effective_is_admin = entry_is_admin
                else:
                    effective_is_admin = res_is_admin
                try:
                    _check_capacity_locked(
                        cleaned,
                        owner_key=owner_key,
                        is_admin=effective_is_admin,
                        replacing_cid=cid,
                        ignore_reservation_key=reservation_key,
                    )
                except CustomFlagPatternCapacityError as exc:
                    if (
                        _is_legacy_cid_covered_locked(cid, cleaned)
                        and cid not in _CHALLENGE_PATTERNS
                        and cid not in _GLOBAL_OVERFLOW_CIDS
                    ):
                        if cleaned in _CUSTOM_FLAG_PATTERNS:
                            _LEGACY_OVERQUOTA_PATTERNS.pop(cleaned, None)
                        continue
                    # Keep quota admission closed, but keep persisted patterns redacted fail-closed.
                    if _unregister_cid_locked(cid):
                        evict_overflowed = True
                    global_pats, _ = _projected_active_patterns_and_user_sets_locked(
                        replacing_cid=cid,
                        ignore_reservation_key=reservation_key,
                    )
                    global_exceeded = (
                        cleaned not in global_pats and len(global_pats) >= MAX_ACTIVE_CUSTOM_FLAG_PATTERNS
                    )
                    if global_exceeded:
                        _record_global_overflow_cid_locked(
                            cid, cleaned, comp, owner_key, effective_is_admin
                        )
                        covered = False
                    else:
                        covered = _register_legacy_redaction_locked(cid, cleaned, comp)
                    saw_defensive_skip = True
                    cap_warnings.append(
                        f"Defensive custom flag regex registration skipped for challenge {cid}: {exc}"
                        if not covered
                        else f"Defensive custom flag regex registration skipped for challenge {cid} (redaction-only fallback active): {exc}"
                    )
                    continue
                if _upsert_cid_locked(cid, cleaned, comp, owner_key):
                    evict_overflowed = True
            if reservation_key is not None:
                _PENDING_RESERVATIONS.pop(reservation_key, None)
                reservation_popped = True
            newly_degraded = _heal_and_recompute_degraded_locked()
            if evict_overflowed and newly_degraded and not saw_defensive_skip:
                cap_warnings.append(
                    "Retaining shared legacy custom flag pattern after active challenge update exceeded "
                    "bounded redaction capacity; fail-closed log redaction engaged."
                )
    finally:
        if reservation_key is not None and not reservation_popped:
            with _CUSTOM_FLAG_LOCK:
                _PENDING_RESERVATIONS.pop(reservation_key, None)

    for wmsg in cap_warnings:
        _emit_safe_capacity_warning(wmsg)


def register_custom_flag_regex(
    pattern: str | None,
    *,
    challenge_id: Any = None,
    owner_id: Any = None,
    is_admin: bool = False,
    enforce_limit: bool = True,
    compiled_pattern: re.Pattern[str] | None = None,
) -> None:
    """Register a validated challenge flag regex so global logs redact active challenge formats."""
    cid = str(challenge_id) if challenge_id is not None else None
    owner_key = str(owner_id) if owner_id is not None else None
    if not pattern or not pattern.strip():
        if cid is not None:
            unregister_custom_flag_regex(cid)
        return
    cleaned = pattern.strip()

    with _CUSTOM_FLAG_LOCK:
        if cid is not None and _CHALLENGE_PATTERNS.get(cid) == cleaned and cleaned in _CUSTOM_FLAG_PATTERNS:
            if owner_key is not None or cid not in _CHALLENGE_OWNERS:
                _CHALLENGE_OWNERS[cid] = owner_key
            _GLOBAL_OVERFLOW_CIDS.pop(cid, None)
            _unregister_legacy_cid_locked(cid)
            _LEGACY_OVERQUOTA_PATTERNS.pop(cleaned, None)
            _heal_and_recompute_degraded_locked()
            return
        cached_compiled = (
            compiled_pattern
            or _CUSTOM_FLAG_PATTERNS.get(cleaned)
            or _LEGACY_OVERQUOTA_PATTERNS.get(cleaned)
            or _LEGACY_PATTERN_COMPILED.get(cleaned)
        )

    if cached_compiled is None:
        from engines.flags import compile_safe_flag_regex

        cached_compiled = compile_safe_flag_regex(cleaned)
        if cached_compiled is None:
            if cid is not None and not enforce_limit:
                unregister_custom_flag_regex(cid)
            return

    lazy_warn: str | None = None
    with _CUSTOM_FLAG_LOCK:
        final_compiled = (
            _CUSTOM_FLAG_PATTERNS.get(cleaned)
            or _LEGACY_OVERQUOTA_PATTERNS.get(cleaned)
            or _LEGACY_PATTERN_COMPILED.get(cleaned)
            or cached_compiled
        )
        if cid is not None:
            if enforce_limit:
                _check_capacity_locked(
                    cleaned,
                    owner_key=owner_key,
                    is_admin=is_admin,
                    replacing_cid=cid,
                )
                evict_ov = _upsert_cid_locked(cid, cleaned, final_compiled, owner_key)
                newly_deg = _heal_and_recompute_degraded_locked()
                if evict_ov and newly_deg:
                    lazy_warn = (
                        "Retaining shared legacy custom flag pattern after active challenge update exceeded "
                        "bounded redaction capacity; fail-closed log redaction engaged."
                    )
            else:
                try:
                    _check_capacity_locked(
                        cleaned,
                        owner_key=owner_key,
                        is_admin=is_admin,
                        replacing_cid=cid,
                    )
                except CustomFlagPatternCapacityError as exc:
                    if (
                        _is_legacy_cid_covered_locked(cid, cleaned)
                        and cid not in _CHALLENGE_PATTERNS
                        and cid not in _GLOBAL_OVERFLOW_CIDS
                    ):
                        if cleaned in _CUSTOM_FLAG_PATTERNS:
                            _LEGACY_OVERQUOTA_PATTERNS.pop(cleaned, None)
                        _heal_and_recompute_degraded_locked()
                    else:
                        _unregister_cid_locked(cid)
                        global_pats, _ = _projected_active_patterns_and_user_sets_locked(replacing_cid=cid)
                        global_exceeded = (
                            cleaned not in global_pats and len(global_pats) >= MAX_ACTIVE_CUSTOM_FLAG_PATTERNS
                        )
                        if global_exceeded:
                            _record_global_overflow_cid_locked(
                                cid, cleaned, final_compiled, owner_key, is_admin
                            )
                            covered = False
                        else:
                            covered = _register_legacy_redaction_locked(cid, cleaned, final_compiled)
                        newly_deg = _heal_and_recompute_degraded_locked()
                        if not covered:
                            if newly_deg:
                                lazy_warn = (
                                    f"Persisted over-quota challenge {cid} exceeded bounded redaction capacity; "
                                    "fail-closed log redaction engaged."
                                )
                        else:
                            lazy_warn = (
                                f"Persisted challenge {cid} exceeds active owner quota; "
                                f"active quota admission skipped and redaction-only fallback enabled ({exc})"
                            )
                else:
                    evict_ov = _upsert_cid_locked(cid, cleaned, final_compiled, owner_key)
                    newly_deg = _heal_and_recompute_degraded_locked()
                    if evict_ov and newly_deg:
                        lazy_warn = (
                            "Retaining shared legacy custom flag pattern after active challenge update exceeded "
                            "bounded redaction capacity; fail-closed log redaction engaged."
                        )
        else:
            evict_ov = False
            if cleaned not in _UNSCOPED_PATTERNS and len(_UNSCOPED_PATTERNS) >= _MAX_UNSCOPED_PATTERNS:
                oldest_unscoped = next(iter(_UNSCOPED_PATTERNS))
                _UNSCOPED_PATTERNS.pop(oldest_unscoped, None)
                evict_ov = _evict_if_unreferenced_locked(oldest_unscoped)
            _UNSCOPED_PATTERNS.pop(cleaned, None)
            _UNSCOPED_PATTERNS[cleaned] = None
            _CUSTOM_FLAG_PATTERNS[cleaned] = final_compiled
            _LEGACY_OVERQUOTA_PATTERNS.pop(cleaned, None)
            newly_deg = _heal_and_recompute_degraded_locked()
            if evict_ov and newly_deg:
                lazy_warn = (
                    "Retaining shared legacy custom flag pattern after active pattern eviction exceeded "
                    "bounded redaction capacity; fail-closed log redaction engaged."
                )

    if lazy_warn is not None:
        _emit_safe_capacity_warning(lazy_warn)


def reconcile_custom_flag_regexes(
    active_rows: Iterable[tuple[Any, ...]],
) -> int:
    """Reset process-local registry, enforce active quota caps, and maintain redaction safety for persisted rows."""
    global _LOG_REDACTION_DEGRADED, _UNTRACKED_OVERFLOW_LATCH
    from engines.flags import compile_safe_flag_regex

    prepared: list[tuple[str, str, re.Pattern[str], str | None, bool]] = []
    local_compiled: dict[str, re.Pattern[str]] = {}
    for row in active_rows:
        ch_id = row[0]
        raw_pat = row[1] if len(row) > 1 else None
        raw_owner = row[2] if len(row) > 2 else None
        raw_is_admin = row[3] if len(row) > 3 else None
        if not raw_pat or not raw_pat.strip():
            continue
        cleaned = raw_pat.strip()
        comp = local_compiled.get(cleaned)
        if comp is None:
            comp = compile_safe_flag_regex(cleaned)
            if comp is None:
                continue
            local_compiled[cleaned] = comp
        owner_key = str(raw_owner) if raw_owner is not None else None
        # Fail closed when owner is missing/NULL so ownerless challenges never inherit admin exemption.
        is_admin_flag = bool(raw_is_admin) if owner_key is not None and raw_is_admin is not None else False
        prepared.append((str(ch_id), cleaned, comp, owner_key, is_admin_flag))

    skipped_global = 0
    skipped_user = 0
    with _CUSTOM_FLAG_LOCK:
        _CHALLENGE_PATTERNS.clear()
        _CHALLENGE_OWNERS.clear()
        _PATTERN_CHALLENGES.clear()
        _UNSCOPED_PATTERNS.clear()
        _LEGACY_OVERQUOTA_PATTERNS.clear()
        _LEGACY_CHALLENGE_PATTERNS.clear()
        _LEGACY_PATTERN_CHALLENGES.clear()
        _LEGACY_PATTERN_COMPILED.clear()
        _GLOBAL_OVERFLOW_CIDS.clear()
        _UNTRACKED_OVERFLOW_LATCH = False
        _LOG_REDACTION_DEGRADED = False
        _PENDING_RESERVATIONS.clear()
        _CUSTOM_FLAG_PATTERNS.clear()
        user_loaded: dict[str, set[str]] = {}
        deferred_legacy: list[tuple[str, str, re.Pattern[str]]] = []
        deferred_global: list[tuple[str, str, re.Pattern[str], str | None, bool]] = []

        # Pass 1: admit active patterns up to owner and global quotas so shared active holders settle first.
        for cid, cleaned, comp, owner_key, is_admin_flag in prepared:
            if not is_admin_flag:
                bucket = _quota_bucket(owner_key)
                u_set = user_loaded.setdefault(bucket, set())
                if cleaned not in u_set and len(u_set) >= MAX_ACTIVE_CUSTOM_FLAG_PATTERNS_PER_USER:
                    skipped_user += 1
                    deferred_legacy.append((cid, cleaned, comp))
                    continue
            if (
                cleaned not in _CUSTOM_FLAG_PATTERNS
                and len(_CUSTOM_FLAG_PATTERNS) >= MAX_ACTIVE_CUSTOM_FLAG_PATTERNS
            ):
                skipped_global += 1
                deferred_global.append((cid, cleaned, comp, owner_key, is_admin_flag))
                continue
            if not is_admin_flag:
                user_loaded[_quota_bucket(owner_key)].add(cleaned)
            _CHALLENGE_PATTERNS[cid] = cleaned
            _CHALLENGE_OWNERS[cid] = owner_key
            _PATTERN_CHALLENGES.setdefault(cleaned, {})[cid] = None
            _CUSTOM_FLAG_PATTERNS[cleaned] = comp

        # Pass 2: record all per-user over-quota legacy references against the settled active set.
        for cid, cleaned, comp in deferred_legacy:
            _register_legacy_redaction_locked(cid, cleaned, comp)

        # Pass 3: record global-overflow challenges so degraded mode heals when capacity frees up.
        for cid, cleaned, comp, owner_key, is_admin_flag in deferred_global:
            _record_global_overflow_cid_locked(cid, cleaned, comp, owner_key, is_admin_flag)

        _heal_and_recompute_degraded_locked()
        degraded = _LOG_REDACTION_DEGRADED
        loaded_count = len(_CUSTOM_FLAG_PATTERNS)

    if skipped_global or skipped_user:
        warn_msg = (
            f"Custom flag regex startup reconciliation skipped {skipped_global} over-global-capacity "
            f"and {skipped_user} over-per-user-capacity challenge patterns from active quota admission "
            f"({MAX_ACTIVE_CUSTOM_FLAG_PATTERNS} global, {MAX_ACTIVE_CUSTOM_FLAG_PATTERNS_PER_USER} per user); "
            f"{'fail-closed log redaction enabled' if degraded else 'redaction-only fallback enabled for skipped per-user patterns'}."
        )
        _emit_safe_capacity_warning(warn_msg)
    return loaded_count


def _snapshot_redaction_state() -> tuple[tuple[re.Pattern[str], ...], bool]:
    with _CUSTOM_FLAG_LOCK:
        pats = (
            *_CUSTOM_FLAG_PATTERNS.values(),
            *(
                comp
                for pat_key, comp in _LEGACY_OVERQUOTA_PATTERNS.items()
                if pat_key not in _CUSTOM_FLAG_PATTERNS
            ),
        )
        return pats, _LOG_REDACTION_DEGRADED


def _redact_string_with_patterns(
    val: str,
    custom_pats: tuple[re.Pattern[str], ...],
    *,
    degraded: bool = False,
) -> str:
    if degraded:
        return _DEGRADED_LOG_REDACTION_NOTICE
    try:
        truncated = False
        if len(val) > _MAX_LOG_REDACT_CHARS:
            # Retain only complete newline-terminated lines so truncated trailing lines never leak partial flags.
            prefix = val[:_MAX_LOG_REDACT_CHARS]
            last_nl = prefix.rfind("\n")
            cleaned = prefix[: last_nl + 1] if last_nl != -1 else ""
            truncated = True
        else:
            cleaned = val

        if not cleaned:
            return _LOG_TRUNCATED_NOTICE if truncated else cleaned

        from engines.flags import redact_matching_spans

        cleaned = redact_matching_spans(
            cleaned, (*custom_pats, *_VALUE_REDACT_PATTERNS), replacement="[REDACTED]"
        )
        if truncated:
            return f"{cleaned}{_LOG_TRUNCATED_NOTICE}"
        return cleaned
    except Exception:
        # Never swallow an unexpected redaction error by returning raw text, and never latch sticky state.
        return _DEGRADED_LOG_REDACTION_NOTICE


def _redact_string(val: str) -> str:
    custom_pats, degraded = _snapshot_redaction_state()
    return _redact_string_with_patterns(val, custom_pats, degraded=degraded)


def _unique_scrubbed_key(target: dict[Any, Any], key: Any) -> Any:
    if key not in target:
        return key
    base = str(key)
    idx = 2
    while f"{base}#{idx}" in target:
        idx += 1
    return f"{base}#{idx}"


def _scrub_sensitive_data_with_patterns(
    obj: Any,
    custom_pats: tuple[re.Pattern[str], ...],
    *,
    degraded: bool,
    max_depth: int = _MAX_STRUCT_DEPTH,
    max_nodes: int = _MAX_STRUCT_NODES,
) -> Any:
    """Recursively scrub sensitive fields, dict keys, and flags using a single redaction snapshot."""
    limit_nodes = max(1, max_nodes)
    node_count = 0

    def _walk(val: Any, depth: int) -> Any:
        nonlocal node_count
        node_count += 1
        if node_count > limit_nodes or depth > max_depth:
            return _STRUCT_LIMIT_NOTICE

        if isinstance(val, dict):
            if val and depth >= max_depth:
                return _STRUCT_LIMIT_NOTICE
            sanitized: dict[Any, Any] = {}
            for raw_k, raw_v in val.items():
                if node_count >= limit_nodes:
                    sanitized[_unique_scrubbed_key(sanitized, "__truncated__")] = (
                        _STRUCT_LIMIT_NOTICE
                    )
                    break
                key_lower = str(raw_k).lower()
                if isinstance(raw_k, str):
                    scrubbed_k: Any = _redact_string_with_patterns(
                        raw_k, custom_pats, degraded=degraded
                    )
                elif raw_k is None or isinstance(raw_k, (bool, int, float)):
                    scrubbed_k = raw_k
                else:
                    scrubbed_k = _redact_string_with_patterns(
                        str(raw_k), custom_pats, degraded=degraded
                    )
                unique_k = _unique_scrubbed_key(sanitized, scrubbed_k)
                if any(frag in key_lower for frag in _SENSITIVE_KEY_FRAGMENTS):
                    node_count += 1
                    sanitized[unique_k] = "[REDACTED]"
                else:
                    sanitized[unique_k] = _walk(raw_v, depth + 1)
            return sanitized
        if isinstance(val, (list, tuple)):
            if val and depth >= max_depth:
                return _STRUCT_LIMIT_NOTICE
            items_out: list[Any] = []
            for item in val:
                if node_count >= limit_nodes:
                    items_out.append(_STRUCT_LIMIT_NOTICE)
                    break
                items_out.append(_walk(item, depth + 1))
            return items_out
        if isinstance(val, str):
            return _redact_string_with_patterns(val, custom_pats, degraded=degraded)
        return val

    return _walk(obj, 0)


def scrub_sensitive_data(
    obj: Any,
    *,
    max_depth: int = _MAX_STRUCT_DEPTH,
    max_nodes: int = _MAX_STRUCT_NODES,
) -> Any:
    """Recursively scrub sensitive fields, dict keys, and flags from log/audit metadata."""
    custom_pats, degraded = _snapshot_redaction_state()
    return _scrub_sensitive_data_with_patterns(
        obj,
        custom_pats,
        degraded=degraded,
        max_depth=max_depth,
        max_nodes=max_nodes,
    )


class JsonFormatter(logging.Formatter):
    """Structured JSON formatter that scrubs sensitive values."""

    def format(self, record: logging.LogRecord) -> str:
        custom_pats, degraded = _snapshot_redaction_state()
        is_safe_notice = bool(getattr(record, "_ctfforge_safe_notice", False))
        payload: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": _redact_string_with_patterns(
                record.getMessage(),
                custom_pats,
                degraded=(False if is_safe_notice else degraded),
            ),
        }
        extra_fields = getattr(record, "extra_fields", None)
        if isinstance(extra_fields, dict):
            payload["context"] = _scrub_sensitive_data_with_patterns(
                extra_fields, custom_pats, degraded=degraded
            )
        if record.exc_info:
            payload["exception"] = _redact_string_with_patterns(
                self.formatException(record.exc_info), custom_pats, degraded=degraded
            )
        return json.dumps(payload, default=str)


def configure_logging(level: int = logging.INFO) -> logging.Logger:
    """Configure application logger once with JSON formatting."""
    logger = logging.getLogger("ctfforge")
    logger.disabled = False
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(JsonFormatter())
        logger.addHandler(handler)
    logger.setLevel(level)
    logger.propagate = False
    return logger
