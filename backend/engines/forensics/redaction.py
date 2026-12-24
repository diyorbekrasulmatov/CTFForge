"""Offset-preserving byte-span flag redaction, boundary-safe text redaction, and filename scrubbing."""

from __future__ import annotations

import functools
import re
import time
from bisect import bisect_left
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from app.uploads.storage import sanitize_filename
from engines.flags import (
    DEFAULT_FLAG_PATTERNS,
    _MASKED_IN_TEXT_RE,
    _MAX_TEXT_SCAN_CHARS,
    _Atom,
    _parse_and_flatten_regex,
    build_flag_patterns,
    compile_safe_flag_regex,
    extract_custom_brace_prefixes,
    extract_flag_candidates,
    is_already_masked_flag,
    redact_flags_in_text,
)

_SCAN_WINDOW_BYTES = 1_048_576       # 1 MiB base window
_BASE_OVERLAP_BYTES = 1_024          # Exceeds all default (<=660 B) & bounded custom (<=512 B) flags
_MAX_SPAN_EXTENSION_BYTES = 2_097_152  # 2 MiB contiguous-token extension ceiling before fail-closed scrub
_UNCLOSED_PREFIX_BUDGET_SECONDS = 0.05
_BYTES_REDACTION_BUDGET_SECONDS = 0.35
_MAX_UNCLOSED_NFA_STEPS = 65_536
_MAX_REDACTION_SPANS = 16_384

_UNCLOSED_DEFAULT_PREFIX_RE = re.compile(
    r"(?:CTF|FLAG|HTB|THM|picoCTF|21F|DUCTF|CSAW|UIUCTF)\{[^{}\r\n]{0,160}\Z",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class ByteRedactionResult:
    redacted_bytes: bytes
    flag_candidates: list[str]
    redacted_spans_count: int


@dataclass(frozen=True)
class _CustomPatternProfile:
    atoms: tuple[_Atom, ...]
    low_alt_branches: tuple[tuple[str, ...], ...]
    is_unbounded: bool
    max_utf16_bytes: int
    allowed_chars: frozenset[str]
    allowed_chars_str: str
    allowed_ascii_bytes: frozenset[int]
    prefix_atom_count: int
    prefix_max_len: int
    prefix_has_alt: bool
    prefix_re: re.Pattern[str] | None
    prefix_anchor_ch: str | None
    prefix_anchor_re: re.Pattern[str] | None
    prefix_anchor_max_before: int
    prefix_anchor_max_after: int
    rest_allowed_chars_str: str
    unbounded_safe_span_res: tuple[re.Pattern[str] | None, ...]
    stop_bytes_run_re: re.Pattern[bytes] | None
    first_chars_u16le: tuple[bytes, ...]
    first_chars_u16be: tuple[bytes, ...]


def _escape_charclass_chars(chars: frozenset[str]) -> str:
    """Format a non-empty character set safely inside ``[...]``."""
    parts: list[str] = []
    for ch in sorted(chars):
        if ch in ("\\", "]", "^", "-"):
            parts.append("\\" + ch)
        else:
            parts.append(ch)
    return "".join(parts)


@functools.lru_cache(maxsize=128)
def _build_custom_profile_cached(raw_pat: str) -> _CustomPatternProfile | None:
    try:
        compiled = compile_safe_flag_regex(raw_pat)
        if compiled is None:
            return None
        atoms = tuple(_parse_and_flatten_regex(compiled.pattern))
    except Exception:
        return None
    if not atoms:
        return None

    is_unbounded = any(a.max_reps is None for a in atoms)
    max_chars = 0
    all_chars: set[str] = set()
    low_branches: list[tuple[str, ...]] = []
    for a in atoms:
        all_chars.update(a.all_chars)
        unit_len = max((len(b) for b in a.alt_branches), default=1)
        reps = a.max_reps if a.max_reps is not None else a.min_reps
        max_chars += unit_len * max(1, reps)
        low_branches.append(tuple(b.lower() for b in a.alt_branches))

    prefix_atoms: list[str] = []
    prefix_atom_count = 0
    prefix_max_len = 0
    prefix_has_alt = False
    for a in atoms:
        if a.is_quantified:
            break
        if a.alt_branches:
            ordered_branches = sorted(a.alt_branches, key=len, reverse=True)
            prefix_atoms.append("(?:" + "|".join(re.escape(b) for b in ordered_branches) + ")")
            prefix_max_len += max(len(b) for b in a.alt_branches)
            prefix_has_alt = True
        elif a.is_char_class:
            prefix_atoms.append("[" + _escape_charclass_chars(a.all_chars) + "]")
            prefix_max_len += 1
        elif a.first_chars:
            ch = min(a.first_chars)
            prefix_atoms.append(re.escape(ch))
            prefix_max_len += 1
        else:
            break
        prefix_atom_count += 1

    rest_chars: set[str] = set()
    for a in atoms[prefix_atom_count:]:
        rest_chars.update(a.all_chars)

    prefix_re = (
        re.compile("".join(prefix_atoms), re.IGNORECASE | re.ASCII)
        if prefix_atom_count > 0
        else None
    )
    prefix_anchor_ch: str | None = None
    prefix_anchor_re: re.Pattern[str] | None = None
    prefix_anchor_max_before = 0
    prefix_anchor_max_after = 0
    if prefix_atom_count > 0:
        unit_max_lens = [
            max((len(b) for b in a.alt_branches), default=1)
            for a in atoms[:prefix_atom_count]
        ]
        # Prefer rightmost prefix anchor disjoint from rest_chars so repeated body chars (e.g. ':')
        # cannot cause O(N) Python anchor-loop spins (POST-R9-AUDIT-01); fall back to prefix_re.search.
        chosen_idx: int | None = None
        for idx in range(prefix_atom_count - 1, -1, -1):
            if (
                not atoms[idx].alt_branches
                and len(atoms[idx].first_chars) == 1
                and not (atoms[idx].all_chars & rest_chars)
            ):
                chosen_idx = idx
                prefix_anchor_ch = next(iter(atoms[idx].first_chars))
                break
        if chosen_idx is None:
            for idx in range(prefix_atom_count - 1, -1, -1):
                if len(atoms[idx].first_chars) == 1 and not (atoms[idx].all_chars & rest_chars):
                    chosen_idx = idx
                    prefix_anchor_ch = next(iter(atoms[idx].first_chars))
                    break
        if chosen_idx is None:
            for idx in range(prefix_atom_count - 1, -1, -1):
                if (
                    not atoms[idx].alt_branches
                    and atoms[idx].all_chars
                    and not (atoms[idx].all_chars & rest_chars)
                ):
                    chosen_idx = idx
                    prefix_anchor_re = re.compile(
                        "[" + _escape_charclass_chars(atoms[idx].all_chars) + "]",
                        re.ASCII,
                    )
                    break
        if chosen_idx is not None:
            prefix_anchor_max_before = sum(unit_max_lens[:chosen_idx])
            # Include (unit_max_lens[chosen_idx] - 1) so multi-char alternation anchors never clip their own branch
            prefix_anchor_max_after = (unit_max_lens[chosen_idx] - 1) + sum(
                unit_max_lens[chosen_idx + 1 :]
            )

    span_res: list[re.Pattern[str] | None] = []
    for idx, a in enumerate(atoms):
        if a.max_reps is None and not a.alt_branches and a.all_chars:
            next_first = atoms[idx + 1].first_chars if idx + 1 < len(atoms) else frozenset()
            safe_chars = a.all_chars - next_first
            if safe_chars:
                span_res.append(re.compile("[" + _escape_charclass_chars(safe_chars) + "]+", re.ASCII))
            else:
                span_res.append(None)
        else:
            span_res.append(None)

    allowed_ascii = frozenset(ord(ch) for ch in all_chars if ord(ch) < 128)
    stop_bytes_run_re: re.Pattern[bytes] | None = None
    if allowed_ascii:
        esc_ascii = _escape_charclass_chars(frozenset(chr(b) for b in allowed_ascii)).encode("ascii")
        stop_bytes_run_re = re.compile(b"[^\x00" + esc_ascii + b"]|\x00{3,}")
    first_chars_ascii = sorted(ord(ch) for ch in atoms[0].first_chars if ord(ch) < 128)
    first_chars_u16le = tuple(bytes([b, 0]) for b in first_chars_ascii)
    first_chars_u16be = tuple(bytes([0, b]) for b in first_chars_ascii)
    return _CustomPatternProfile(
        atoms=atoms,
        low_alt_branches=tuple(low_branches),
        is_unbounded=is_unbounded,
        max_utf16_bytes=max(64, max_chars * 2),
        allowed_chars=frozenset(all_chars),
        allowed_chars_str="".join(sorted(all_chars)),
        allowed_ascii_bytes=allowed_ascii,
        prefix_atom_count=prefix_atom_count,
        prefix_max_len=prefix_max_len,
        prefix_has_alt=prefix_has_alt,
        prefix_re=prefix_re,
        prefix_anchor_ch=prefix_anchor_ch,
        prefix_anchor_re=prefix_anchor_re,
        prefix_anchor_max_before=prefix_anchor_max_before,
        prefix_anchor_max_after=prefix_anchor_max_after,
        rest_allowed_chars_str="".join(sorted(rest_chars)),
        unbounded_safe_span_res=tuple(span_res),
        stop_bytes_run_re=stop_bytes_run_re,
        first_chars_u16le=first_chars_u16le,
        first_chars_u16be=first_chars_u16be,
    )


def _build_custom_profile(
    custom_regex: str | None,
    compiled_custom: re.Pattern[str] | None,
) -> _CustomPatternProfile | None:
    raw_pat = (
        custom_regex.strip()
        if custom_regex and custom_regex.strip()
        else (compiled_custom.pattern if compiled_custom is not None else "")
    )
    if not raw_pat:
        return None
    return _build_custom_profile_cached(raw_pat)


def _atom_can_consume_prefix_at_end(atom: _Atom, tail: str) -> bool:
    """Return True if non-empty ``tail`` is a valid prefix of ``atom`` at a truncation boundary."""
    if not tail:
        return True
    if atom.alt_branches:
        low_tail = tail.lower()
        return any(br.lower().startswith(low_tail) for br in atom.alt_branches)
    return len(tail) == 1 and tail[0] in atom.all_chars


def _nfa_epsilon_close_map(
    active: dict[tuple[int, int, int, int], int],
    atoms: tuple[_Atom, ...],
) -> None:
    """In-place epsilon-closure advancing completed atoms (branch_idx == -1) while keeping earliest start."""
    num_atoms = len(atoms)
    work = list(active.items())
    while work:
        state, start_pos = work.pop()
        a_idx, reps, b_idx, _c_off = state
        if b_idx != -1 or a_idx >= num_atoms:
            continue
        if reps >= atoms[a_idx].min_reps:
            nxt = (a_idx + 1, 0, -1, 0)
            prev = active.get(nxt)
            if prev is None or start_pos < prev:
                active[nxt] = start_pos
                work.append((nxt, start_pos))


def _nfa_step_char(
    active: dict[tuple[int, int, int, int], int],
    ch: str,
    atoms: tuple[_Atom, ...],
    low_alt_branches: tuple[tuple[str, ...], ...],
) -> dict[tuple[int, int, int, int], int]:
    """Advance all Thompson NFA states by a single character ``ch`` without substring slicing."""
    num_atoms = len(atoms)
    ch_low = ch.lower()
    next_active: dict[tuple[int, int, int, int], int] = {}

    def _record(state: tuple[int, int, int, int], start_pos: int) -> None:
        prev = next_active.get(state)
        if prev is None or start_pos < prev:
            next_active[state] = start_pos

    for (a_idx, reps, b_idx, c_off), start_pos in active.items():
        if a_idx >= num_atoms:
            continue
        atom = atoms[a_idx]
        if b_idx >= 0:
            br_low = low_alt_branches[a_idx][b_idx]
            if ch_low == br_low[c_off]:
                if c_off + 1 == len(br_low):
                    next_reps = min(reps + 1, atom.min_reps) if atom.max_reps is None else reps + 1
                    _record((a_idx, next_reps, -1, 0), start_pos)
                else:
                    _record((a_idx, reps, b_idx, c_off + 1), start_pos)
            continue

        if atom.max_reps is not None and reps >= atom.max_reps:
            continue

        branches = low_alt_branches[a_idx]
        if branches:
            for nb_idx, br_low in enumerate(branches):
                if br_low and ch_low == br_low[0]:
                    if len(br_low) == 1:
                        next_reps = min(reps + 1, atom.min_reps) if atom.max_reps is None else reps + 1
                        _record((a_idx, next_reps, -1, 0), start_pos)
                    else:
                        _record((a_idx, reps, nb_idx, 1), start_pos)
        elif ch in atom.all_chars:
            next_reps = min(reps + 1, atom.min_reps) if atom.max_reps is None else reps + 1
            _record((a_idx, next_reps, -1, 0), start_pos)

    return next_active


def _is_alive_custom_prefix(sub: str, atoms: tuple[_Atom, ...]) -> bool:
    """Deterministically test whether non-empty ``sub`` is a valid prefix of ``atoms`` in O(len(sub))."""
    if not sub or not atoms or sub[0] not in atoms[0].first_chars:
        return False

    low_alt_branches = tuple(tuple(b.lower() for b in a.alt_branches) for a in atoms)
    active: dict[tuple[int, int, int, int], int] = {(0, 0, -1, 0): 0}
    for ch in sub:
        _nfa_epsilon_close_map(active, atoms)
        active = _nfa_step_char(active, ch, atoms, low_alt_branches)
        if not active:
            return False
    return True


def _nfa_can_reach_end(
    text: str,
    start_pos: int,
    end_pos: int,
    prof: _CustomPatternProfile,
    prefix_start: int,
    deadline: float,
    total_steps: int,
    *,
    start_atom_idx: int | None = None,
) -> tuple[bool, int]:
    """Return True if NFA starting at ``start_atom_idx`` stays alive to ``end_pos``.

    Uses C-level span matching to skip across pure single-state unbounded repetitions and
    enforces a fail-closed cooperative step and wall-clock budget (POST-R7-AUDIT-01).
    """
    atoms = prof.atoms
    low_branches = prof.low_alt_branches
    span_res = prof.unbounded_safe_span_res
    num_atoms = len(atoms)
    init_atom = prof.prefix_atom_count if start_atom_idx is None else start_atom_idx
    active: dict[tuple[int, int, int, int], int] = {(init_atom, 0, -1, 0): prefix_start}
    pos = start_pos

    while pos < end_pos and active:
        if len(active) == 1:
            (a_idx, reps, b_idx, _c_off), sp = next(iter(active.items()))
            if (
                b_idx == -1
                and a_idx < num_atoms
                and atoms[a_idx].max_reps is None
                and reps >= atoms[a_idx].min_reps
            ):
                span_re = span_res[a_idx]
                if span_re is not None:
                    m_span = span_re.match(text, pos, end_pos)
                    if m_span is not None:
                        pos = m_span.end()
                        active = {(a_idx, atoms[a_idx].min_reps, -1, 0): sp}
                        continue

        total_steps += 1
        if total_steps >= _MAX_UNCLOSED_NFA_STEPS or (
            (total_steps & 255) == 0 and time.monotonic() >= deadline
        ):
            # Fail closed on budget exhaustion so no potential unclosed flag token can leak.
            return True, total_steps

        _nfa_epsilon_close_map(active, atoms)
        active = _nfa_step_char(active, text[pos], atoms, low_branches)
        pos += 1

    return bool(active), total_steps


def _run_bounded_tail_nfa(
    text: str,
    scan_start: int,
    n: int,
    prof: _CustomPatternProfile,
    deadline: float,
    total_steps: int,
) -> int | None:
    """Run Thompson NFA over a bounded suffix [scan_start, n) with fail-closed budget enforcement."""
    atoms = prof.atoms
    low_branches = prof.low_alt_branches
    first_set = atoms[0].first_chars
    min_prefix_len = min(2, len(atoms))
    last_eligible_start = n - min_prefix_len
    start_state = (0, 0, -1, 0)
    active: dict[tuple[int, int, int, int], int] = {}

    for pos in range(scan_start, n):
        ch = text[pos]
        if pos <= last_eligible_start and ch in first_set and start_state not in active:
            active[start_state] = pos
        if not active:
            continue
        total_steps += 1
        if total_steps >= _MAX_UNCLOSED_NFA_STEPS or (
            (total_steps & 255) == 0 and time.monotonic() >= deadline
        ):
            return min(active.values())
        _nfa_epsilon_close_map(active, atoms)
        active = _nfa_step_char(active, ch, atoms, low_branches)

    return min(active.values()) if active else None


def _find_unclosed_flag_prefix_ex(
    text: str,
    *,
    custom_regex: str | None = None,
    compiled_custom: re.Pattern[str] | None = None,
    deadline: float | None = None,
    include_default: bool = True,
) -> tuple[int | None, bool]:
    """Return ``(earliest_char_index, budget_exhausted)`` for an unclosed flag prefix touching ``len(text)``."""
    if not text:
        return None, False

    earliest: int | None = None
    budget_exhausted = False
    if include_default:
        # Default unclosed prefix cannot exceed max ~170 chars (longest prefix + '{' + 160 body chars).
        m_def = _UNCLOSED_DEFAULT_PREFIX_RE.search(text, max(0, len(text) - 200))
        if m_def is not None:
            earliest = m_def.start()

    prof = _build_custom_profile(custom_regex, compiled_custom)
    if prof is not None:
        n = len(text)
        # Walk back in C via str.rstrip over full allowed tail so >2 MiB flags cannot fail open
        tail_start = len(text.rstrip(prof.allowed_chars_str))
        if tail_start < n:
            atoms = prof.atoms
            min_prefix_len = min(2, len(atoms))
            last_eligible_start = n - min_prefix_len
            local_deadline = time.monotonic() + _UNCLOSED_PREFIX_BUDGET_SECONDS
            eff_deadline = local_deadline if deadline is None else min(local_deadline, deadline)
            total_steps = 0
            custom_earliest: int | None = None

            if prof.prefix_re is not None and prof.prefix_atom_count > 0:
                rest_tail_start = (
                    len(text.rstrip(prof.rest_allowed_chars_str))
                    if prof.rest_allowed_chars_str
                    else n
                )
                scan_pos = max(tail_start, rest_tail_start - prof.prefix_max_len)

                def _check_prefix_window(
                    win_lo: int,
                    win_hi: int,
                    *,
                    max_start: int | None = None,
                    update_scan_pos: bool = True,
                ) -> bool:
                    nonlocal custom_earliest, total_steps, scan_pos, budget_exhausted
                    w_pos = win_lo
                    limit = min(last_eligible_start, max_start if max_start is not None else win_hi - 1)
                    if custom_earliest is not None:
                        limit = min(limit, custom_earliest - 1)
                    while w_pos <= limit:
                        total_steps += 1
                        if total_steps >= _MAX_UNCLOSED_NFA_STEPS or (
                            (total_steps & 63) == 0 and time.monotonic() >= eff_deadline
                        ):
                            budget_exhausted = True
                            custom_earliest = (
                                w_pos if custom_earliest is None else min(custom_earliest, w_pos)
                            )
                            return True
                        m_pref = prof.prefix_re.search(text, w_pos, win_hi)  # type: ignore[union-attr]
                        if m_pref is None or m_pref.start() > limit:
                            break
                        pref_reach = (
                            m_pref.start() + prof.prefix_max_len
                            if prof.prefix_has_alt
                            else m_pref.end()
                        )
                        if pref_reach >= rest_tail_start:
                            if m_pref.end() == n:
                                custom_earliest = (
                                    m_pref.start()
                                    if custom_earliest is None
                                    else min(custom_earliest, m_pref.start())
                                )
                                break
                            if prof.prefix_has_alt:
                                alive, total_steps = _nfa_can_reach_end(
                                    text,
                                    m_pref.start(),
                                    n,
                                    prof,
                                    m_pref.start(),
                                    eff_deadline,
                                    total_steps,
                                    start_atom_idx=0,
                                )
                            else:
                                alive, total_steps = _nfa_can_reach_end(
                                    text,
                                    m_pref.end(),
                                    n,
                                    prof,
                                    m_pref.start(),
                                    eff_deadline,
                                    total_steps,
                                )
                            if total_steps >= _MAX_UNCLOSED_NFA_STEPS or time.monotonic() >= eff_deadline:
                                budget_exhausted = True
                            if alive:
                                custom_earliest = (
                                    m_pref.start()
                                    if custom_earliest is None
                                    else min(custom_earliest, m_pref.start())
                                )
                                break
                        w_pos = m_pref.start() + 1
                        if update_scan_pos and w_pos > scan_pos:
                            scan_pos = w_pos
                    return False

                if prof.prefix_anchor_ch is not None or prof.prefix_anchor_re is not None:
                    p_search = scan_pos
                    while scan_pos <= last_eligible_start and p_search < n:
                        total_steps += 1
                        if total_steps >= _MAX_UNCLOSED_NFA_STEPS or (
                            (total_steps & 63) == 0 and time.monotonic() >= eff_deadline
                        ):
                            budget_exhausted = True
                            custom_earliest = (
                                scan_pos
                                if custom_earliest is None
                                else min(custom_earliest, scan_pos)
                            )
                            break
                        if prof.prefix_anchor_ch is not None:
                            p_anc = text.find(prof.prefix_anchor_ch, p_search, n)
                            if p_anc == -1:
                                break
                        else:
                            m_anc = prof.prefix_anchor_re.search(text, p_search, n)  # type: ignore[union-attr]
                            if m_anc is None:
                                break
                            p_anc = m_anc.start()
                        win_lo = max(scan_pos, p_anc - prof.prefix_anchor_max_before)
                        if custom_earliest is not None and win_lo >= custom_earliest:
                            break
                        win_hi = min(n, p_anc + 1 + prof.prefix_anchor_max_after)
                        if _check_prefix_window(
                            win_lo,
                            win_hi,
                            max_start=p_anc,
                            update_scan_pos=False,
                        ):
                            break
                        if win_lo > scan_pos:
                            scan_pos = win_lo
                        p_search = p_anc + 1
                else:
                    _check_prefix_window(scan_pos, n)

                if custom_earliest is None:
                    # Only suffixes truncated mid-way through the leading prefix can still match near n.
                    partial_start = max(tail_start, n - prof.prefix_max_len)
                    custom_earliest = _run_bounded_tail_nfa(
                        text, partial_start, n, prof, eff_deadline, total_steps
                    )
                    if time.monotonic() >= eff_deadline:
                        budget_exhausted = True
                elif prof.prefix_has_alt:
                    # Earlier incomplete alternation prefix may overlap a later completed shorter branch (POST-R10.1 review).
                    partial_start = max(tail_start, n - prof.prefix_max_len)
                    if partial_start < custom_earliest:
                        tail_hit = _run_bounded_tail_nfa(
                            text, partial_start, n, prof, eff_deadline, total_steps
                        )
                        if time.monotonic() >= eff_deadline:
                            budget_exhausted = True
                        if tail_hit is not None:
                            custom_earliest = min(custom_earliest, tail_hit)
            else:
                if (n - tail_start) > _MAX_SPAN_EXTENSION_BYTES:
                    # Fail closed cleanly when an all-quantified unbounded tail exceeds 2 MiB budget
                    custom_earliest = tail_start
                else:
                    custom_earliest = _run_bounded_tail_nfa(
                        text, tail_start, n, prof, eff_deadline, total_steps
                    )
                    if time.monotonic() >= eff_deadline:
                        budget_exhausted = True

            if custom_earliest is not None:
                earliest = custom_earliest if earliest is None else min(earliest, custom_earliest)

    return earliest, budget_exhausted


def find_unclosed_flag_prefix_char_index(
    text: str,
    *,
    custom_regex: str | None = None,
    compiled_custom: re.Pattern[str] | None = None,
    deadline: float | None = None,
) -> int | None:
    """Return earliest char index of an unclosed default or custom flag prefix touching ``len(text)``.

    Combines C-level prefix filtering and unbounded-span skipping with a bounded Thompson NFA
    and fail-closed cooperative budget to eliminate both O(N^2) blowups and multi-second pure-Python
    tail scans (POST-R6-AUDIT-01, POST-R7-AUDIT-01, POST-R9-AUDIT-01).
    """
    earliest, _ = _find_unclosed_flag_prefix_ex(
        text,
        custom_regex=custom_regex,
        compiled_custom=compiled_custom,
        deadline=deadline,
        include_default=True,
    )
    return earliest


def redact_forensics_text(
    text: str,
    *,
    custom_regex: str | None = None,
    compiled_custom: re.Pattern[str] | None = None,
    trailing_truncated: bool = False,
    max_output_chars: int | None = None,
) -> str:
    """Mask complete and incomplete matches on original input before presentation slicing."""
    if not text:
        return text

    resolved_custom = (
        compiled_custom
        if compiled_custom is not None
        else (compile_safe_flag_regex(custom_regex) if custom_regex and custom_regex.strip() else None)
    )
    cut_idx = None
    if trailing_truncated and len(text) <= _MAX_TEXT_SCAN_CHARS:
        cut_idx = find_unclosed_flag_prefix_char_index(
            text, custom_regex=custom_regex, compiled_custom=resolved_custom
        )
    redacted = redact_flags_in_text(
        text, custom_regex=custom_regex, compiled_custom=resolved_custom, incomplete_from=cut_idx
    )

    if max_output_chars is not None and len(redacted) > max_output_chars:
        sliced = redacted[:max_output_chars]
        # Ensure presentation slicing never cuts mid-way through a custom pre-brace mask token
        cut_mask_idx = find_unclosed_flag_prefix_char_index(
            sliced, custom_regex=custom_regex, compiled_custom=resolved_custom
        )
        if cut_mask_idx is not None:
            sliced = sliced[:cut_mask_idx] + "***REDACTED***"
            sliced = sliced[:max_output_chars]
        return sliced
    return redacted


def _is_unmasked_flag(
    val: str,
    *,
    allowed_prefixes: frozenset[str] | tuple[str, ...] = (),
) -> bool:
    cleaned = val.strip()
    return (
        bool(cleaned)
        and not is_already_masked_flag(cleaned, allowed_prefixes=allowed_prefixes)
        and cleaned != "[incomplete flag token redacted]"
    )


def _is_clean_utf16_flag_text(
    val: str,
    *,
    allow_trailing_high_surrogate: bool = False,
    allow_control_chars: bool = False,
    allowed_prefixes: frozenset[str] | tuple[str, ...] = (),
) -> bool:
    """Allow default bodies with controls for masking. Exclude NULs separately when vaulting."""
    if not _is_unmasked_flag(val, allowed_prefixes=allowed_prefixes):
        return False
    last_idx = len(val) - 1
    for idx, ch in enumerate(val):
        code = ord(ch)
        if ch == "\t":
            continue
        if allow_trailing_high_surrogate and idx == last_idx and 0xD800 <= code <= 0xDBFF:
            continue
        if allow_control_chars and ((code < 0x20 and ch not in ("\r", "\n")) or code == 0x7F or (0xD800 <= code <= 0xDFFF)):
            continue
        if code < 0x20 or code == 0x7F or (0xD800 <= code <= 0xDFFF):
            return False
    return True


def _merge_spans(spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
    if not spans:
        return []
    ordered = sorted(spans)
    merged: list[tuple[int, int]] = [ordered[0]]
    for start, end in ordered[1:]:
        prev_start, prev_end = merged[-1]
        if start <= prev_end:
            merged[-1] = (prev_start, max(prev_end, end))
        else:
            merged.append((start, end))
    return merged


def _byte_in_unbounded_run(data: bytes, idx: int, allowed_ascii: frozenset[int]) -> bool:
    """Return True if ``data[idx]`` can belong to an ASCII or UTF-16 run of ``allowed_ascii``."""
    if idx < 0 or idx >= len(data):
        return False
    b = data[idx]
    if b in allowed_ascii:
        return True
    if b == 0 and (
        (idx > 0 and data[idx - 1] in allowed_ascii)
        or (idx + 1 < len(data) and data[idx + 1] in allowed_ascii)
    ):
        return True
    return False


def _extend_unbounded_run_right(
    data: bytes,
    start: int,
    limit: int,
    profile: _CustomPatternProfile,
) -> int:
    """Advance ``start`` rightward in C across allowed ASCII or 1-2 NUL UTF-16 byte runs up to ``limit``."""
    if start >= limit:
        return start
    pos = start
    allowed = profile.allowed_ascii_bytes
    if profile.stop_bytes_run_re is not None and allowed:
        while pos < limit and (pos - start) < 2 and _byte_in_unbounded_run(data, pos, allowed):
            pos += 1
        if (pos - start) < 2 or pos >= limit:
            return pos
        # Search from `start` so `\x00{3,}` straddling `pos` is never under-counted as `\x00{2}`
        m = profile.stop_bytes_run_re.search(data, start, limit)
        cand = limit if m is None else max(pos, m.start())
        while cand > pos and not _byte_in_unbounded_run(data, cand - 1, allowed):
            cand -= 1
        pos = cand
    while pos < limit and _byte_in_unbounded_run(data, pos, allowed):
        pos += 1
    return pos


def _file_extend_unbounded_left(
    fh: Any,
    read_start: int,
    min_left: int,
    total_size: int,
    profile: _CustomPatternProfile,
) -> int:
    """Move ``read_start`` leftward across file ``fh`` in C-speed 64 KiB chunks down to ``min_left``."""
    cur = read_start
    while cur > min_left:
        step_sz = min(65_536, cur - min_left)
        chunk_start = cur - step_sz
        # Include up to 2 bytes on each side as context for double-NUL symmetric checks across chunk boundaries
        read_from = max(0, chunk_start - 2)
        ctx_end = min(total_size, cur + 2)
        fh.seek(read_from)
        buf = fh.read(ctx_end - read_from)
        ctx_len = ctx_end - cur
        rev_buf = buf[::-1]
        consumed = _extend_unbounded_run_right(rev_buf, ctx_len, ctx_len + step_sz, profile) - ctx_len
        cur -= consumed
        if consumed < step_sz:
            break
    return cur


def _file_extend_unbounded_right(
    fh: Any,
    read_end: int,
    max_right: int,
    total_size: int,
    profile: _CustomPatternProfile,
) -> int:
    """Move ``read_end`` rightward across file ``fh`` in C-speed 64 KiB chunks up to ``max_right``."""
    cur = read_end
    while cur < max_right:
        step_sz = min(65_536, max_right - cur)
        ctx_start = max(0, cur - 2)
        read_to = min(total_size, cur + step_sz + 2)
        fh.seek(ctx_start)
        buf = fh.read(read_to - ctx_start)
        ctx_len = cur - ctx_start
        consumed = _extend_unbounded_run_right(buf, ctx_len, ctx_len + step_sz, profile) - ctx_len
        cur += consumed
        if consumed < step_sz:
            break
    return cur


def _scan_single_window(
    window: bytes,
    *,
    base_offset: int,
    patterns: tuple[re.Pattern[str], ...],
    profile: _CustomPatternProfile | None,
    window_truncated_right: bool,
    min_unclosed_abs_start: int | None = None,
    deadline: float | None = None,
    raw_spans: list[tuple[int, int]],
    candidate_hits: list[tuple[int, int, str]],
    max_candidate_hits: int = 4_096,
) -> bool:
    """Scan a single window across UTF-8/Latin-1 (surrogateescape) and even/odd UTF-16LE & UTF-16BE.

    Returns ``True`` if halted fail-closed on cooperative budget exhaustion.
    """
    has_lbrace_u8 = b"{" in window
    custom_pat = patterns[0] if len(patterns) > len(DEFAULT_FLAG_PATTERNS) else None
    allowed_prefixes = extract_custom_brace_prefixes(
        custom_pat.pattern if custom_pat is not None else None
    )
    u8_pats = patterns if has_lbrace_u8 else ((custom_pat,) if custom_pat is not None else ())

    # 1. UTF-8 + single-byte raw bytes via lossless surrogateescape bijection
    if u8_pats or (window_truncated_right and (has_lbrace_u8 or profile is not None)):
        u8_text = window.decode("utf-8", errors="surrogateescape")
        if "{***REDACTED***}" in u8_text:
            u8_pats = (*u8_pats, _MASKED_IN_TEXT_RE)
        is_pure_ascii = u8_text.isascii()
        for pat in u8_pats:
            if deadline is not None and time.monotonic() >= deadline:
                raw_spans.append((base_offset, base_offset + len(window)))
                return True
            prev_char_pos = 0
            prev_byte_pos = 0
            for idx_m, m in enumerate(pat.finditer(u8_text)):
                if len(raw_spans) >= _MAX_REDACTION_SPANS or (
                    deadline is not None and (idx_m & 255) == 255 and time.monotonic() >= deadline
                ):
                    raw_spans.append((base_offset, base_offset + len(window)))
                    return True
                val_raw = m.group(0)
                if not _is_unmasked_flag(val_raw, allowed_prefixes=allowed_prefixes):
                    continue
                if is_pure_ascii:
                    b_start = base_offset + m.start()
                    b_end = base_offset + m.end()
                    clean_cand = val_raw.strip()
                else:
                    if m.start() >= prev_char_pos:
                        prev_byte_pos += len(
                            u8_text[prev_char_pos : m.start()].encode("utf-8", errors="surrogateescape")
                        )
                    else:
                        prev_byte_pos = len(
                            u8_text[: m.start()].encode("utf-8", errors="surrogateescape")
                        )
                    match_b = val_raw.encode("utf-8", errors="surrogateescape")
                    prev_char_pos = m.end()
                    cur_b_start = prev_byte_pos
                    prev_byte_pos += len(match_b)
                    b_start = base_offset + cur_b_start
                    b_end = base_offset + prev_byte_pos
                    clean_cand = match_b.decode("utf-8", errors="replace").strip()
                raw_spans.append((b_start, b_end))
                # Mask all matching bytes even when unsafe as vault text.
                if pat is not _MASKED_IN_TEXT_RE and len(candidate_hits) < max_candidate_hits and "\x00" not in clean_cand:
                    candidate_hits.append((b_start, b_end, clean_cand))

        if window_truncated_right:
            cut_char = find_unclosed_flag_prefix_char_index(
                u8_text,
                compiled_custom=custom_pat,
                deadline=deadline,
            )
            if cut_char is not None:
                cut_b = (
                    cut_char
                    if is_pure_ascii
                    else len(u8_text[:cut_char].encode("utf-8", errors="surrogateescape"))
                )
                if cut_b < len(window) and (
                    min_unclosed_abs_start is None or (base_offset + cut_b) < min_unclosed_abs_start
                ):
                    raw_spans.append((base_offset + cut_b, base_offset + len(window)))

    # 2. Even & odd byte alignments in UTF-16LE and UTF-16BE (skip when zero NULs present)
    if b"\x00" not in window:
        return False

    for parity in (0, 1):
        avail = len(window) - parity
        even_len = avail & ~1
        if even_len < 2:
            continue
        sub_view = window[parity : parity + even_len]
        for codec in ("utf-16-le", "utf-16-be"):
            if deadline is not None and time.monotonic() >= deadline:
                raw_spans.append((base_offset, base_offset + len(window)))
                return True
            need_def = (b"{\x00" if codec == "utf-16-le" else b"\x00{") in sub_view
            if custom_pat is None:
                need_custom = False
            elif profile is not None and (
                profile.first_chars_u16le if codec == "utf-16-le" else profile.first_chars_u16be
            ):
                needles = (
                    profile.first_chars_u16le if codec == "utf-16-le" else profile.first_chars_u16be
                )
                need_custom = any(nb in sub_view for nb in needles)
            else:
                need_custom = True

            if not need_def and not need_custom:
                continue

            u16_text = sub_view.decode(codec, errors="surrogatepass")
            if need_def and need_custom:
                active_u16_pats = patterns
            elif need_custom and custom_pat is not None:
                active_u16_pats = (custom_pat,)
            else:
                active_u16_pats = DEFAULT_FLAG_PATTERNS
            if "{***REDACTED***}" in u16_text:
                active_u16_pats = (*active_u16_pats, _MASKED_IN_TEXT_RE)

            for pat in active_u16_pats:
                if deadline is not None and time.monotonic() >= deadline:
                    raw_spans.append((base_offset, base_offset + len(window)))
                    return True
                prev_char_pos = 0
                prev_byte_pos = 0
                is_default_pat = pat in DEFAULT_FLAG_PATTERNS
                for idx_m, m in enumerate(pat.finditer(u16_text)):
                    if len(raw_spans) >= _MAX_REDACTION_SPANS or (
                        deadline is not None and (idx_m & 255) == 255 and time.monotonic() >= deadline
                    ):
                        raw_spans.append((base_offset, base_offset + len(window)))
                        return True
                    val_u16 = m.group(0)
                    if not _is_clean_utf16_flag_text(
                        val_u16,
                        allow_control_chars=is_default_pat,
                        allowed_prefixes=allowed_prefixes,
                    ):
                        continue
                    if m.start() >= prev_char_pos:
                        prev_byte_pos += len(
                            u16_text[prev_char_pos : m.start()].encode(codec, errors="surrogatepass")
                        )
                    else:
                        prev_byte_pos = len(
                            u16_text[: m.start()].encode(codec, errors="surrogatepass")
                        )
                    match_b_len = len(val_u16.encode(codec, errors="surrogatepass"))
                    prev_char_pos = m.end()
                    b_start = base_offset + parity + prev_byte_pos
                    prev_byte_pos += match_b_len
                    b_end = b_start + match_b_len
                    raw_spans.append((b_start, b_end))
                    if pat is not _MASKED_IN_TEXT_RE and len(candidate_hits) < max_candidate_hits and "\x00" not in val_u16:
                        clean_u16 = val_u16.encode("utf-8", errors="replace").decode("utf-8").strip()
                        if clean_u16:
                            candidate_hits.append((b_start, b_end, clean_u16))

            if window_truncated_right:
                if need_def:
                    cut_def, _ = _find_unclosed_flag_prefix_ex(
                        u16_text,
                        compiled_custom=None,
                        deadline=deadline,
                        include_default=True,
                    )
                    if cut_def is not None and (
                        _is_clean_utf16_flag_text(
                            u16_text[cut_def:],
                            allow_trailing_high_surrogate=True,
                            allow_control_chars=True,
                        )
                        and _is_unmasked_flag(u16_text[cut_def:] + "}")
                    ):
                        cut_b_def = parity + len(
                            u16_text[:cut_def].encode(codec, errors="surrogatepass")
                        )
                        if cut_b_def < len(window) and (
                            min_unclosed_abs_start is None
                            or (base_offset + cut_b_def) < min_unclosed_abs_start
                        ):
                            raw_spans.append((base_offset + cut_b_def, base_offset + len(window)))

                if need_custom and custom_pat is not None:
                    cut_cust, cust_budget_exhausted = _find_unclosed_flag_prefix_ex(
                        u16_text,
                        compiled_custom=custom_pat,
                        deadline=deadline,
                        include_default=False,
                    )
                    if cust_budget_exhausted:
                        raw_spans.append((base_offset, base_offset + len(window)))
                        return True
                    if cut_cust is not None and (
                        _is_clean_utf16_flag_text(
                            u16_text[cut_cust:],
                            allow_trailing_high_surrogate=True,
                            allowed_prefixes=allowed_prefixes,
                        )
                        and _is_unmasked_flag(
                            u16_text[cut_cust:] + "}", allowed_prefixes=allowed_prefixes
                        )
                    ):
                        cut_b_cust = parity + len(
                            u16_text[:cut_cust].encode(codec, errors="surrogatepass")
                        )
                        if cut_b_cust < len(window) and (
                            min_unclosed_abs_start is None
                            or (base_offset + cut_b_cust) < min_unclosed_abs_start
                        ):
                            raw_spans.append((base_offset + cut_b_cust, base_offset + len(window)))
    return False


def _scan_flag_spans_in_bytes(
    data: bytes,
    *,
    patterns: tuple[re.Pattern[str], ...],
    profile: _CustomPatternProfile | None,
    trailing_truncated: bool = False,
    deadline: float | None = None,
) -> tuple[list[tuple[int, int]], list[tuple[int, int, str]]]:
    """Return merged (byte_start, byte_end) spans and all (start, end, flag_str) hits."""
    n = len(data)
    if n == 0 or not patterns:
        return [], []

    raw_spans: list[tuple[int, int]] = []
    candidate_hits: list[tuple[int, int, str]] = []
    overlap = max(_BASE_OVERLAP_BYTES, profile.max_utf16_bytes if profile is not None else 0)

    offset = 0
    carry_open_run = False
    while offset < n:
        if deadline is not None and time.monotonic() >= deadline:
            # Fail closed across any unscanned suffix so cooperative deadlines never leak flags.
            raw_spans.append((offset, n))
            break
        win_end = min(n, offset + _SCAN_WINDOW_BYTES)
        hit_extension_cap = False
        if (
            win_end < n
            and profile is not None
            and profile.is_unbounded
            and _byte_in_unbounded_run(data, win_end - 1, profile.allowed_ascii_bytes)
        ):
            ext_limit = min(n, win_end + _MAX_SPAN_EXTENSION_BYTES)
            win_end = _extend_unbounded_run_right(data, win_end, ext_limit, profile)
            if win_end < n and _byte_in_unbounded_run(
                data, win_end, profile.allowed_ascii_bytes
            ):
                hit_extension_cap = True

        carried_to_end = False
        if carry_open_run and profile is not None and profile.is_unbounded:
            carry_end = _extend_unbounded_run_right(data, offset, win_end, profile)
            if carry_end > offset:
                raw_spans.append((offset, carry_end))
                if carry_end >= win_end:
                    carried_to_end = True

        win_spans_before = len(raw_spans)
        next_offset = max(offset + 1, win_end - overlap)
        is_trunc_right = hit_extension_cap or (win_end == n and trailing_truncated)
        # Unclosed matches starting inside [next_offset, win_end) are deferred to the next overlapping
        # window so benign partial prefixes at an artificial 3 MiB window boundary are never over-scrubbed.
        min_unclosed = next_offset if (hit_extension_cap and win_end < n) else None
        halted_budget = _scan_single_window(
            data[offset:win_end],
            base_offset=offset,
            patterns=patterns,
            profile=profile,
            window_truncated_right=is_trunc_right,
            min_unclosed_abs_start=min_unclosed,
            deadline=deadline,
            raw_spans=raw_spans,
            candidate_hits=candidate_hits,
        )
        if halted_budget:
            if win_end < n:
                raw_spans.append((win_end, n))
            break

        win_reached_end = any(
            s < next_offset and e >= win_end for s, e in raw_spans[win_spans_before:]
        )
        carry_open_run = bool(hit_extension_cap and (win_reached_end or carried_to_end))

        if win_end >= n:
            break
        offset = next_offset

    return _merge_spans(raw_spans), candidate_hits


_CROSS_RUN_SPLIT_BYTE_RE = re.compile(rb"[\x00-\x08\x0b-\x0c\x0e-\x1f\x7f-\xff]")


def find_cross_run_flag_spans(
    data: bytes,
    *,
    compiled_custom: re.Pattern[str] | None = None,
    custom_regex: str | None = None,
    trailing_truncated: bool = False,
    deadline: float | None = None,
) -> tuple[list[tuple[int, int]], list[str]]:
    """Scan ``data`` for flags when NUL (UTF-16 cross-alignment/BMP splits) or split control/non-ASCII bytes exist."""
    if not data or _CROSS_RUN_SPLIT_BYTE_RE.search(data) is None:
        return [], []
    resolved_custom = (
        compiled_custom
        if compiled_custom is not None
        else (compile_safe_flag_regex(custom_regex) if custom_regex and custom_regex.strip() else None)
    )
    patterns = build_flag_patterns(custom_regex, compiled_custom=resolved_custom)
    profile = _build_custom_profile(custom_regex, resolved_custom)
    eff_deadline = time.monotonic() + _BYTES_REDACTION_BUDGET_SECONDS if deadline is None else deadline
    merged_spans, hits = _scan_flag_spans_in_bytes(
        data,
        patterns=patterns,
        profile=profile,
        trailing_truncated=trailing_truncated,
        deadline=eff_deadline,
    )
    seen: set[str] = set()
    cands: list[str] = []
    for _s, _e, val in hits:
        if val not in seen:
            seen.add(val)
            cands.append(val)
            if len(cands) >= 50:
                break
    return merged_spans, cands


def scrub_cross_run_flag_overlap(
    raw_s: str,
    *,
    match_start: int,
    match_end: int,
    cross_spans: list[tuple[int, int]],
    stride: int = 1,
) -> str:
    """Mask sub-ranges of ``raw_s`` belonging to multi-byte flags that cross ``[match_start, match_end)``."""
    if not cross_spans or not raw_s:
        return raw_s
    char_overlaps: list[tuple[int, int]] = []
    n_chars = len(raw_s)
    # Sorted disjoint spans: only the immediate predecessor can cross the
    # left edge. Restarting at zero for each printable run is quadratic.
    first = max(0, bisect_left(cross_spans, (match_start, 0)) - 1)
    for idx in range(first, len(cross_spans)):
        s, e = cross_spans[idx]
        if s >= match_end:
            break
        # Spans strictly contained within [match_start, match_end) are handled by redact_flags_in_text
        # (preserving canonical FLAG{***REDACTED***} tokens); only mask spans extending beyond it.
        if e <= match_start:
            continue
        if s >= match_start and e <= match_end:
            continue
        ov_s = max(0, (max(match_start, s) - match_start) // stride)
        ov_e = min(n_chars, (min(match_end, e) - match_start + stride - 1) // stride)
        if ov_e > ov_s:
            char_overlaps.append((ov_s, ov_e))
    if not char_overlaps:
        return raw_s
    merged_chars = _merge_spans(char_overlaps)
    parts: list[str] = []
    cur = 0
    for cs, ce in merged_chars:
        if cs > cur:
            parts.append(raw_s[cur:cs])
        parts.append("***REDACTED***")
        cur = ce
    if cur < n_chars:
        parts.append(raw_s[cur:])
    return "".join(parts)


def redact_flags_in_bytes(
    data: bytes,
    *,
    custom_regex: str | None = None,
    compiled_custom: re.Pattern[str] | None = None,
    max_candidates: int = 50,
    trailing_truncated: bool = False,
    deadline: float | None = None,
) -> ByteRedactionResult:
    """Scrub UTF-8/ASCII, UTF-16LE, and UTF-16BE flag spans in-place with '*' preserving byte offsets."""
    if not data:
        return ByteRedactionResult(redacted_bytes=b"", flag_candidates=[], redacted_spans_count=0)

    resolved_custom = (
        compiled_custom
        if compiled_custom is not None
        else (compile_safe_flag_regex(custom_regex) if custom_regex and custom_regex.strip() else None)
    )
    patterns = build_flag_patterns(custom_regex, compiled_custom=resolved_custom)
    profile = _build_custom_profile(custom_regex, resolved_custom)
    eff_deadline = time.monotonic() + _BYTES_REDACTION_BUDGET_SECONDS if deadline is None else deadline
    merged_spans, hits = _scan_flag_spans_in_bytes(
        data,
        patterns=patterns,
        profile=profile,
        trailing_truncated=trailing_truncated,
        deadline=eff_deadline,
    )
    if not merged_spans:
        return ByteRedactionResult(redacted_bytes=data, flag_candidates=[], redacted_spans_count=0)

    out = bytearray(data)
    for start, end in merged_spans:
        span_len = max(0, end - start)
        if span_len > 0:
            out[start:end] = b"*" * span_len

    seen: set[str] = set()
    candidates: list[str] = []
    for _s, _e, val in hits:
        if val not in seen:
            seen.add(val)
            candidates.append(val)
            if len(candidates) >= max_candidates:
                break

    return ByteRedactionResult(
        redacted_bytes=bytes(out),
        flag_candidates=candidates,
        redacted_spans_count=len(merged_spans),
    )


def redact_image_metadata(
    value: bytes | str,
    *,
    compiled_custom: re.Pattern[str] | None,
    collect_flags_fn: Callable[[str], None],
    max_output_chars: int,
    max_input_units: int = 65_536,
    trailing_truncated: bool = False,
    deadline: float | None = None,
) -> tuple[str, bool]:
    """Inspect bounded image metadata before converting or clipping the preview.

    Pillow exposes GIF comments as bytes and PNG tEXt/zTXt as Latin-1 strings.
    A UTF-16 marker contains NULs in its ASCII prefix. Recover those bytes
    losslessly so the byte scanner can inspect both alignments and byte orders.
    """
    if deadline is not None and time.monotonic() >= deadline:
        return "[metadata value omitted: inspection deadline]", True
    truncated = trailing_truncated or len(value) > max_input_units
    sample = value[:max_input_units]
    has_nul = b"\0" in sample if isinstance(sample, bytes) else "\0" in sample
    if has_nul:
        encoding = "utf-8"
        if isinstance(sample, bytes):
            data = sample
        else:
            try:
                data = sample.encode("latin-1")
                encoding = "latin-1"
            except UnicodeEncodeError:
                data = sample.encode("utf-8", errors="replace")
        result = redact_flags_in_bytes(
            data, compiled_custom=compiled_custom, trailing_truncated=truncated, deadline=deadline
        )
        for candidate in result.flag_candidates:
            collect_flags_fn(candidate)
        # A single LF byte need not be a line boundary in a multibyte field.
        if truncated:
            return "[metadata value omitted: incomplete binary field]", True
        text = result.redacted_bytes.decode(encoding, errors="replace")
    else:
        # Keep canonical text masks for ordinary UTF-8 comments. For oversized
        # fields, only complete lines can safely survive an input boundary.
        text = sample.decode("utf-8", errors="replace") if isinstance(sample, bytes) else sample
        if truncated:
            last_lf = text.rfind("\n")
            if last_lf < 0:
                limit = "65536-char" if max_input_units == 65_536 else "nested"
                return f"[metadata value omitted: exceeded {limit} safety limit]", True
            text = text[: last_lf + 1]
        collect_flags_fn(text)
    if deadline is not None and time.monotonic() >= deadline:
        return "[metadata value omitted: inspection deadline]", True
    return (
        redact_forensics_text(text, compiled_custom=compiled_custom, max_output_chars=max_output_chars),
        truncated or len(text) > max_output_chars,
    )


def read_redacted_blob_slice(
    blob_path: Path,
    offset: int,
    limit: int,
    *,
    custom_regex: str | None = None,
    compiled_custom: re.Pattern[str] | None = None,
    max_candidates: int = 50,
    deadline: float | None = None,
) -> tuple[bytes, int, list[str], int]:
    """Read [offset : offset+limit] with delimiter-aware lookaround so boundary-split flags are redacted."""
    if offset < 0 or limit <= 0:
        raise ValueError("Invalid slice offset or limit")

    total_size = blob_path.stat().st_size
    if offset >= total_size or total_size == 0:
        return b"", total_size, [], 0
    eff_deadline = time.monotonic() + _BYTES_REDACTION_BUDGET_SECONDS if deadline is None else deadline

    resolved_custom = (
        compiled_custom
        if compiled_custom is not None
        else (compile_safe_flag_regex(custom_regex) if custom_regex and custom_regex.strip() else None)
    )
    patterns = build_flag_patterns(custom_regex, compiled_custom=resolved_custom)
    profile = _build_custom_profile(custom_regex, resolved_custom)
    lookaround = max(_BASE_OVERLAP_BYTES, profile.max_utf16_bytes if profile is not None else 0)

    read_start = max(0, offset - lookaround)
    target_end = min(total_size, offset + limit)
    read_end = min(total_size, target_end + lookaround)
    right_capped = False
    left_capped = False

    with open(blob_path, "rb") as fh:
        if profile is not None and profile.is_unbounded:
            # Extend left along contiguous allowed custom bytes up to 2 MiB in C-speed chunks
            min_left = max(0, read_start - _MAX_SPAN_EXTENSION_BYTES)
            read_start = _file_extend_unbounded_left(fh, read_start, min_left, total_size, profile)
            if read_start > 0 and read_start == min_left:
                ctx_start = max(0, read_start - 2)
                ctx_end = min(total_size, read_start + 1)
                fh.seek(ctx_start)
                ctx_bytes = fh.read(ctx_end - ctx_start)
                if _byte_in_unbounded_run(
                    ctx_bytes, (read_start - 1) - ctx_start, profile.allowed_ascii_bytes
                ):
                    left_capped = True

            # Extend right along contiguous allowed custom bytes up to 2 MiB in C-speed chunks
            max_right = min(total_size, read_end + _MAX_SPAN_EXTENSION_BYTES)
            read_end = _file_extend_unbounded_right(fh, read_end, max_right, total_size, profile)
            if read_end < total_size and read_end == max_right:
                ctx_start = max(0, read_end - 1)
                ctx_end = min(total_size, read_end + 2)
                fh.seek(ctx_start)
                ctx_bytes = fh.read(ctx_end - ctx_start)
                if _byte_in_unbounded_run(
                    ctx_bytes, read_end - ctx_start, profile.allowed_ascii_bytes
                ):
                    right_capped = True

        fh.seek(read_start)
        context_buf = fh.read(read_end - read_start)

    rel_start = offset - read_start
    rel_end = min(len(context_buf), rel_start + (target_end - offset))

    merged_spans, hits = _scan_flag_spans_in_bytes(
        context_buf,
        patterns=patterns,
        profile=profile,
        trailing_truncated=right_capped,
        deadline=eff_deadline,
    )

    if left_capped and rel_end > rel_start:
        # Fail closed if a single >2 MiB uninterrupted custom-token run exceeded left lookbehind
        merged_spans = _merge_spans([*merged_spans, (rel_start, rel_end)])

    if not merged_spans:
        return context_buf[rel_start:rel_end], total_size, [], 0

    redacted_ctx = bytearray(context_buf)
    intersecting_spans = 0
    for s, e in merged_spans:
        if e > rel_start and s < rel_end:
            intersecting_spans += 1
        redacted_ctx[s:e] = b"*" * (e - s)

    seen: set[str] = set()
    candidates: list[str] = []
    for s, e, val in hits:
        if e > rel_start and s < rel_end and val not in seen:
            seen.add(val)
            candidates.append(val)
            if len(candidates) >= max_candidates:
                break

    return bytes(redacted_ctx[rel_start:rel_end]), total_size, candidates, intersecting_spans


def format_hex_lines(chunk: bytes, *, base_offset: int = 0) -> list[dict[str, Any]]:
    """Format a byte slice into 16-byte hex and printable-ASCII rows."""
    lines: list[dict[str, Any]] = []
    for rel in range(0, len(chunk), 16):
        row = chunk[rel : rel + 16]
        lines.append(
            {
                "offset": base_offset + rel,
                "offset_hex": f"0x{base_offset + rel:08x}",
                "hex": " ".join(f"{b:02x}" for b in row),
                "ascii": "".join(chr(b) if 32 <= b < 127 else "." for b in row),
            }
        )
    return lines


def sanitize_forensics_filename(
    raw_name: str | None,
    *,
    custom_regex: str | None = None,
    compiled_custom: re.Pattern[str] | None = None,
    flatten_relpath: bool = False,
) -> str:
    """Scrub default/custom flag spans from a filename before applying safe storage sanitization."""
    if not raw_name:
        return "extracted.bin"

    cleaned = raw_name.replace("\x00", "").strip()
    if flatten_relpath:
        cleaned = cleaned.replace("\\", "/").strip("/")
        cleaned = "__".join(part for part in cleaned.split("/") if part and part not in (".", ".."))

    resolved_custom = (
        compiled_custom
        if compiled_custom is not None
        else (compile_safe_flag_regex(custom_regex) if custom_regex and custom_regex.strip() else None)
    )
    for pat in build_flag_patterns(custom_regex, compiled_custom=resolved_custom):
        cleaned = pat.sub("REDACTED", cleaned)

    safe = sanitize_filename(cleaned)
    return safe if safe != "uploaded.bin" else "extracted.bin"
