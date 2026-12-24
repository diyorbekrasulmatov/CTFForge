"""Deterministic flag pattern extraction, restricted linear-time regex grammar, and redaction.

Custom flag regex grammar limits (enforced by ``validate_safe_flag_regex``):
- Maximum pattern length: 256 characters.
- Positive ASCII literals, bounded groups (depth <= 3, total <= 4,
  at most 1 literal-only alternation group with <= 12 branches), explicit positive
  ASCII character classes ``[...]`` with valid ascending ``a-z``/``A-Z``/``0-9`` ranges,
  and ``\\d``/``\\w`` shorthands under ``re.ASCII``; ASCII identifier group names only.
- Non-nullable quantifiers only (``+``, ``{m}``, ``{m,}``, ``{m,n}`` with ``m >= 1``,
  individual upper bound <= 256, ASCII digits ``[0-9]`` only). All quantifiers including
  ``{1}`` count toward quantified limits and require barriers.
- At most 4 variable-length tokens, at most 8 quantified tokens, at most 8
  character-class tokens, cumulative repetition/match work <= 256 (alternation cost
  is the sum of branch lengths), unquantified total work <= 64, inline ``(?i:...)``
  work <= 32, and self-overlapping prefix work <= 24.
- Every regex must start with an unquantified literal prefix, and every
  quantified token requires an earlier disjoint unquantified fixed delimiter
  (plus mutually disjoint separators between variable tokens and lookahead
  disjointness).
- Extraction and redaction scan/process at most 2,500,000 characters fail-closed.
"""

from __future__ import annotations

import functools
import heapq
import re
import string
from dataclasses import dataclass
from typing import Any

from app.core.crypto import _CANONICAL_DEFAULT_FLAG_PREFIXES, mask_flag

DEFAULT_FLAG_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"(?:CTF|FLAG|HTB|THM|picoCTF|21F|DUCTF|CSAW|UIUCTF)\{[^{}\r\n]{3,160}\}",
        re.IGNORECASE,
    ),
    re.compile(r"flag\{[^{}\r\n]{3,160}\}", re.IGNORECASE),
)

_MAX_REGEX_LEN = 256
_MAX_GROUP_DEPTH = 3
_MAX_TOTAL_GROUPS = 4
_MAX_ALTERNATION_GROUPS = 1
_MAX_ALTERNATION_BRANCHES = 12
_MAX_QUANTIFIER_BOUND = 256
_MAX_VARIABLE_ATOMS = 4
_MAX_QUANTIFIED_ATOMS = 8
_MAX_CHAR_CLASS_ATOMS = 8
_MAX_CUMULATIVE_WORK = 256
_MAX_UNQUANTIFIED_WORK = 64
_MAX_CI_GROUP_WORK = 32
_MAX_SELF_OVERLAP_WORK = 24
_MAX_TEXT_SCAN_CHARS = 2_500_000
_REDACT_LIMIT_NOTICE = "\n[content truncated at 2500000-char redaction safety limit]\n"
_MAX_STRUCT_DEPTH = 32
_MAX_STRUCT_NODES = 50_000
_STRUCT_LIMIT_NOTICE = "[structure truncated at safety limit]"

_DIGITS = frozenset("0123456789")
_WORD_CHARS = frozenset(string.ascii_letters + string.digits + "_")
_LITERAL_ESCAPES = frozenset(r"\{}()[]+-*?^$.|/_:,;!@#%&~=`'\"<>")


def _expand_ci(chars: set[str] | frozenset[str]) -> frozenset[str]:
    """Expand ASCII letters to both cases so inline (?i:...) never hides overlap."""
    out: set[str] = set()
    for ch in chars:
        out.add(ch)
        if "a" <= ch <= "z" or "A" <= ch <= "Z":
            out.add(ch.lower())
            out.add(ch.upper())
    return frozenset(out)


@dataclass(frozen=True)
class _Atom:
    first_chars: frozenset[str]
    all_chars: frozenset[str]
    min_reps: int
    max_reps: int | None
    is_anchor: bool = False
    is_char_class: bool = False
    has_quantifier: bool = False
    in_ci_group: bool = False
    match_cost: int = 1
    alt_branches: tuple[str, ...] = ()

    @property
    def is_variable(self) -> bool:
        return self.max_reps is None or self.max_reps > self.min_reps

    @property
    def is_quantified(self) -> bool:
        return self.has_quantifier or self.is_variable or self.min_reps > 1


def _atom_self_overlap_cost(atom: _Atom, ch_lower: str) -> tuple[int, bool]:
    """Compute per-offset comparison work on a run of ``ch_lower`` and whether matching can pass."""
    if atom.alt_branches:
        total = 0
        can_advance = False
        for branch in atom.alt_branches:
            run = 0
            for c in branch:
                if c.lower() == ch_lower:
                    run += 1
                else:
                    break
            total += run + (1 if run < len(branch) else 0)
            if run == len(branch):
                can_advance = True
        return total, can_advance
    if ch_lower in atom.all_chars:
        return atom.match_cost, True
    return 0, False


@dataclass
class _ParsedGroup:
    is_alternation: bool = False
    is_ci: bool = False
    branches: list[list[_Atom]] = None  # type: ignore[assignment]
    pure_literal_branches: list[list[str]] = None  # type: ignore[assignment]
    has_non_literal_in_branch: bool = False

    def __post_init__(self) -> None:
        self.branches = [[]]
        self.pure_literal_branches = [[]]


def _parse_quantifier(pattern: str, idx: int) -> tuple[bool, int, int | None, int]:
    """Parse optional non-nullable quantifier -> (has_q, min_reps, max_reps, next_idx)."""
    n = len(pattern)
    if idx >= n:
        return False, 1, 1, idx

    ch = pattern[idx]
    if ch in "*?":
        raise ValueError(f"Nullable quantifier '{ch}' is prohibited in restricted flag regex")

    if ch == "+":
        end = idx + 1
        if end < n and pattern[end] in "?+":
            end += 1
        return True, 1, None, end

    if ch == "{":
        m = re.match(r"\{([0-9]+)(?:,([0-9]*))?\}", pattern[idx:], re.ASCII)
        if not m:
            raise ValueError("Invalid quantifier syntax near '{'")
        min_v = int(m.group(1))
        max_str = m.group(2)
        if min_v < 1:
            raise ValueError("Quantifiers with min < 1 (nullable) are prohibited in flag regex")
        if min_v > _MAX_QUANTIFIER_BOUND:
            raise ValueError("Quantifier lower bound exceeds maximum (256)")
        if max_str is None:
            max_v: int | None = min_v
        elif max_str == "":
            max_v = None
        else:
            max_v = int(max_str)
            if max_v > _MAX_QUANTIFIER_BOUND:
                raise ValueError("Quantifier upper bound exceeds maximum (256)")
            if max_v < min_v:
                raise ValueError("Invalid quantifier range")
        end = idx + m.end()
        if end < n and pattern[end] in "?+":
            end += 1
        return True, min_v, max_v, end

    return False, 1, 1, idx


def _parse_char_class(pattern: str, start_idx: int) -> tuple[frozenset[str], int]:
    """Parse positive '[...]' character class into an exact case-expanded ASCII set."""
    n = len(pattern)
    idx = start_idx + 1
    if idx >= n:
        raise ValueError("Unterminated character class in regex")

    if pattern[idx] == "^":
        raise ValueError(
            "Negated character classes '[^...]' are prohibited in custom flag regex; use an explicit positive class"
        )

    # Track parsed items as (single_char_or_none, shorthand_set_or_none, was_escaped)
    items: list[tuple[str | None, frozenset[str] | None, bool]] = []
    closed = False
    while idx < n:
        ch = pattern[idx]
        if ch == "]":
            closed = True
            idx += 1
            break
        if ch == "[":
            raise ValueError("Unescaped '[' inside character class must be escaped as '\\['")
        if ch == "\\":
            if idx + 1 >= n:
                raise ValueError("Trailing backslash inside character class")
            esc = pattern[idx + 1]
            idx += 2
            if esc == "d":
                items.append((None, _DIGITS, True))
            elif esc == "w":
                items.append((None, _WORD_CHARS, True))
            elif esc in ("r", "n", "t", "s", "S", "D", "W"):
                raise ValueError(
                    f"Control, whitespace, or negated escape '\\{esc}' is prohibited in custom flag regex"
                )
            elif esc in _LITERAL_ESCAPES:
                items.append((esc, None, True))
            else:
                raise ValueError(f"Unsupported escape '\\{esc}' in character class")
            continue

        if ord(ch) < 32 or ord(ch) > 126:
            raise ValueError("Control or non-ASCII character is prohibited in character class")
        items.append((ch, None, False))
        idx += 1

    if not closed:
        raise ValueError("Unterminated character class in regex")

    raw_chars: set[str] = set()
    i = 0
    while i < len(items):
        cur_ch, cur_set, cur_escaped = items[i]
        if i + 2 < len(items) and items[i + 1] == ("-", None, False):
            hi_ch, _hi_set, hi_escaped = items[i + 2]
            if cur_ch is None or hi_ch is None or cur_escaped or hi_escaped:
                raise ValueError(
                    "Character class ranges require unescaped alphanumeric endpoints (a-z, A-Z, 0-9)"
                )
            same_subrange = (
                ("0" <= cur_ch <= "9" and "0" <= hi_ch <= "9")
                or ("a" <= cur_ch <= "z" and "a" <= hi_ch <= "z")
                or ("A" <= cur_ch <= "Z" and "A" <= hi_ch <= "Z")
            )
            if not same_subrange or ord(cur_ch) > ord(hi_ch):
                raise ValueError("Character class range must be an ascending a-z, A-Z, or 0-9 range")
            if i + 3 < len(items) and items[i + 3] == ("-", None, False):
                raise ValueError("Chained or ambiguous '-' in character class")
            raw_chars.update(chr(c) for c in range(ord(cur_ch), ord(hi_ch) + 1))
            i += 3
            continue
        if items[i] == ("-", None, False):
            raise ValueError(
                "Unescaped '-' in character class must form a valid a-z, A-Z, or 0-9 range; escape literal '-' as '\\-'"
            )
        if cur_set is not None:
            raw_chars.update(cur_set)
        elif cur_ch is not None:
            raw_chars.add(cur_ch)
        i += 1

    if not raw_chars:
        raise ValueError("Empty character class is prohibited")
    return _expand_ci(raw_chars), idx


def _parse_and_flatten_regex(pattern: str) -> list[_Atom]:
    """Parse restricted flag regex into a flattened sequence of non-anchor atoms."""
    n = len(pattern)
    idx = 0
    stack: list[_ParsedGroup] = [_ParsedGroup()]
    total_groups = 0
    alternation_groups = 0
    ci_depth = 0

    def _emit_literal(ch: str, min_r: int, max_r: int | None, has_q: bool) -> None:
        cur = stack[-1]
        if has_q or len(stack) > 1:
            if cur.is_alternation and has_q:
                raise ValueError("Quantifiers are prohibited inside alternation branches")
        cur.pure_literal_branches[-1].append(ch)
        if has_q:
            cur.has_non_literal_in_branch = True
        cset = _expand_ci({ch})
        cost = max_r if max_r is not None else min_r
        cur.branches[-1].append(
            _Atom(
                first_chars=cset,
                all_chars=cset,
                min_reps=min_r,
                max_reps=max_r,
                is_char_class=False,
                has_quantifier=has_q,
                in_ci_group=(ci_depth > 0),
                match_cost=cost,
            )
        )

    while idx < n:
        ch = pattern[idx]

        if ch == "\\":
            if idx + 1 >= n:
                raise ValueError("Trailing backslash in regex")
            nxt = pattern[idx + 1]
            if nxt.isdigit() or nxt == "g":
                raise ValueError("Backreferences are prohibited in flag regex")
            idx += 2
            if nxt in ("A", "Z"):
                raise ValueError("String/line anchors (^, $, \\A, \\Z) are prohibited in flag regex")
            if nxt in ("b", "B"):
                has_q, _, _, _ = _parse_quantifier(pattern, idx)
                if has_q:
                    raise ValueError("Quantifiers on anchors are prohibited")
                stack[-1].has_non_literal_in_branch = True
                stack[-1].branches[-1].append(
                    _Atom(first_chars=frozenset(), all_chars=frozenset(), min_reps=1, max_reps=1, is_anchor=True)
                )
                continue
            if nxt in ("d", "w"):
                cset = _DIGITS if nxt == "d" else _WORD_CHARS
                cset_ci = _expand_ci(cset)
                has_q, min_r, max_r, idx = _parse_quantifier(pattern, idx)
                cur = stack[-1]
                cur.has_non_literal_in_branch = True
                cost = max_r if max_r is not None else min_r
                cur.branches[-1].append(
                    _Atom(
                        first_chars=cset_ci,
                        all_chars=cset_ci,
                        min_reps=min_r,
                        max_reps=max_r,
                        is_char_class=True,
                        has_quantifier=has_q,
                        in_ci_group=(ci_depth > 0),
                        match_cost=cost,
                    )
                )
                continue
            if nxt in ("r", "n", "t", "s", "S", "D", "W"):
                raise ValueError(
                    f"Control, whitespace, or negated escape '\\{nxt}' is prohibited in custom flag regex"
                )
            if nxt not in _LITERAL_ESCAPES:
                raise ValueError(f"Unsupported escape '\\{nxt}' in flag regex")
            has_q, min_r, max_r, idx = _parse_quantifier(pattern, idx)
            _emit_literal(nxt, min_r, max_r, has_q)
            continue

        if ch == "[":
            cset, idx = _parse_char_class(pattern, idx)
            has_q, min_r, max_r, idx = _parse_quantifier(pattern, idx)
            cur = stack[-1]
            cur.has_non_literal_in_branch = True
            cost = max_r if max_r is not None else min_r
            cur.branches[-1].append(
                _Atom(
                    first_chars=cset,
                    all_chars=cset,
                    min_reps=min_r,
                    max_reps=max_r,
                    is_char_class=True,
                    has_quantifier=has_q,
                    in_ci_group=(ci_depth > 0),
                    match_cost=cost,
                )
            )
            continue

        if ch == "(":
            is_ci_open = False
            if idx + 1 < n and pattern[idx + 1] == "?":
                rest = pattern[idx + 2 :]
                if rest.startswith("=") or rest.startswith("!") or rest.startswith("<=") or rest.startswith("<!"):
                    raise ValueError("Lookaround assertions are prohibited in flag regex")
                if rest.startswith("P="):
                    raise ValueError("Named backreferences are prohibited in flag regex")
                if rest.startswith("(") or rest.startswith("R") or rest.startswith("#"):
                    raise ValueError("Conditional, recursive, and comment groups are prohibited in flag regex")
                if rest.startswith(":"):
                    idx += 3
                elif rest.startswith("P<"):
                    gt = pattern.find(">", idx + 4)
                    if gt == -1:
                        raise ValueError("Invalid named group in regex")
                    group_name = pattern[idx + 4 : gt]
                    if not group_name or not group_name.isascii() or not group_name.isidentifier():
                        raise ValueError("Named group must use a valid ASCII identifier")
                    idx = gt + 1
                elif rest.startswith("i:"):
                    idx += 4
                    is_ci_open = True
                else:
                    raise ValueError("Unsupported regex group extension")
            else:
                idx += 1

            total_groups += 1
            if total_groups > _MAX_TOTAL_GROUPS:
                raise ValueError(f"Regex exceeds maximum of {_MAX_TOTAL_GROUPS} groups")
            if len(stack) > _MAX_GROUP_DEPTH:
                raise ValueError(f"Regex group nesting exceeds maximum depth ({_MAX_GROUP_DEPTH})")
            stack[-1].has_non_literal_in_branch = True
            stack.append(_ParsedGroup(is_ci=is_ci_open))
            if is_ci_open:
                ci_depth += 1
            continue

        if ch == ")":
            if len(stack) <= 1:
                raise ValueError("Unbalanced ')' in regex")
            frame = stack.pop()
            frame_in_ci = ci_depth > 0
            if frame.is_ci:
                ci_depth -= 1
            idx += 1
            has_q, _, _, _ = _parse_quantifier(pattern, idx)
            if has_q:
                raise ValueError("Quantifiers on groups are prohibited in restricted flag regex")

            parent = stack[-1]
            if frame.is_alternation:
                if frame.has_non_literal_in_branch:
                    raise ValueError("Alternation branches may contain only unquantified literals")
                lit_strings = ["".join(chars) for chars in frame.pure_literal_branches]
                if len(lit_strings) > _MAX_ALTERNATION_BRANCHES:
                    raise ValueError(
                        f"Alternation group exceeds maximum of {_MAX_ALTERNATION_BRANCHES} branches"
                    )
                if any(not s or len(s) > 32 for s in lit_strings):
                    raise ValueError("Alternation branches must be non-empty literals (1..32 chars)")
                lows = [s.lower() for s in lit_strings]
                for i in range(len(lows)):
                    for j in range(len(lows)):
                        if i != j and lows[i].startswith(lows[j]):
                            raise ValueError("Overlapping or duplicate alternation branches are prohibited")
                first_union = _expand_ci({s[0] for s in lit_strings})
                all_union = _expand_ci({c for s in lit_strings for c in s})
                parent.branches[-1].append(
                    _Atom(
                        first_chars=first_union,
                        all_chars=all_union,
                        min_reps=1,
                        max_reps=1,
                        is_char_class=False,
                        has_quantifier=False,
                        in_ci_group=frame_in_ci,
                        match_cost=sum(len(s) for s in lit_strings),
                        alt_branches=tuple(lit_strings),
                    )
                )
            else:
                inner_atoms = frame.branches[0]
                if not inner_atoms:
                    raise ValueError("Empty groups are prohibited in flag regex")
                parent.branches[-1].extend(inner_atoms)
            continue

        if ch == "|":
            if len(stack) <= 1:
                raise ValueError("Top-level alternation '|' is prohibited outside a literal group")
            cur = stack[-1]
            if not cur.is_alternation:
                alternation_groups += 1
                if alternation_groups > _MAX_ALTERNATION_GROUPS:
                    raise ValueError("At most one alternation group is allowed per flag regex")
                cur.is_alternation = True
            if cur.has_non_literal_in_branch:
                raise ValueError("Alternation branches may contain only unquantified literals")
            cur.branches.append([])
            cur.pure_literal_branches.append([])
            idx += 1
            continue

        if ch == ".":
            raise ValueError("Unescaped wildcard '.' is prohibited; use an explicit character class")

        if ch in "*+?{":
            raise ValueError(f"Dangling or unsupported quantifier '{ch}' in regex")

        if ch in "^$":
            raise ValueError("String/line anchors (^, $, \\A, \\Z) are prohibited in flag regex")

        if ord(ch) < 32 or ord(ch) > 126:
            raise ValueError("Non-printable ASCII characters must be escaped")
        idx += 1
        has_q, min_r, max_r, idx = _parse_quantifier(pattern, idx)
        _emit_literal(ch, min_r, max_r, has_q)

    if len(stack) != 1:
        raise ValueError("Unbalanced '(' in regex")

    return [atom for atom in stack[0].branches[0] if not atom.is_anchor]


def validate_safe_flag_regex(pattern: str) -> re.Pattern[str]:
    """Validate and compile a restricted linear-time flag regex (Python 3.14 compatible)."""
    cleaned = pattern.strip()
    if not cleaned:
        raise ValueError("Regex pattern cannot be empty")
    if len(cleaned) > _MAX_REGEX_LEN:
        raise ValueError(f"Regex pattern exceeds {_MAX_REGEX_LEN} characters")

    atoms = _parse_and_flatten_regex(cleaned)
    if not atoms:
        raise ValueError("Flag regex must match at least one non-empty character")
    if atoms[0].is_quantified or atoms[0].is_char_class:
        raise ValueError("Flag regex must start with an unquantified fixed literal prefix")

    total_work = sum(a.match_cost for a in atoms)
    if total_work > _MAX_CUMULATIVE_WORK:
        raise ValueError(
            f"Regex exceeds maximum cumulative repetition/match work budget ({_MAX_CUMULATIVE_WORK})"
        )

    unquantified_work = sum(a.match_cost for a in atoms if not a.is_quantified)
    if unquantified_work > _MAX_UNQUANTIFIED_WORK:
        raise ValueError(
            f"Regex unquantified prefix/branch work exceeds maximum ({_MAX_UNQUANTIFIED_WORK})"
        )

    ci_work = sum(a.match_cost for a in atoms if a.in_ci_group)
    if ci_work > _MAX_CI_GROUP_WORK:
        raise ValueError(
            f"Inline case-insensitive group work exceeds maximum ({_MAX_CI_GROUP_WORK})"
        )

    for ch_lower in {ch.lower() for ch in atoms[0].first_chars}:
        overlap_work = 0
        for atom in atoms:
            step_cost, can_advance = _atom_self_overlap_cost(atom, ch_lower)
            overlap_work += step_cost
            if overlap_work > _MAX_SELF_OVERLAP_WORK:
                raise ValueError(
                    f"Regex self-overlapping prefix work exceeds safe bound ({_MAX_SELF_OVERLAP_WORK})"
                )
            if not can_advance:
                break

    char_class_count = sum(1 for a in atoms if a.is_char_class)
    if char_class_count > _MAX_CHAR_CLASS_ATOMS:
        raise ValueError(f"Regex exceeds maximum of {_MAX_CHAR_CLASS_ATOMS} character-class tokens")

    quantified_count = sum(1 for a in atoms if a.is_quantified)
    if quantified_count > _MAX_QUANTIFIED_ATOMS:
        raise ValueError(f"Regex exceeds maximum of {_MAX_QUANTIFIED_ATOMS} quantified tokens")

    variable_count = sum(1 for a in atoms if a.is_variable)
    if variable_count > _MAX_VARIABLE_ATOMS:
        raise ValueError(f"Regex exceeds maximum of {_MAX_VARIABLE_ATOMS} variable-length tokens")

    last_var_idx: int | None = None
    for i, atom in enumerate(atoms):
        if atom.is_quantified:
            # Every quantified token (including {1}, fixed {n}, and variable '+','{m,}','{m,n}')
            # requires an earlier unquantified disjoint delimiter to prevent repeated partial matches.
            has_barrier = any(
                (not prev.is_quantified) and not (prev.all_chars & atom.all_chars)
                for prev in atoms[:i]
            )
            if not has_barrier:
                raise ValueError(
                    "Quantified token requires an unquantified disjoint fixed-prefix delimiter"
                )
        if atom.is_variable:
            if i < len(atoms) - 1:
                nxt = atoms[i + 1]
                if atom.all_chars & nxt.first_chars:
                    raise ValueError(
                        "Unsafe regex: variable-length token overlaps with following token"
                    )
            if last_var_idx is not None:
                prev_var = atoms[last_var_idx]
                has_mid_barrier = any(
                    (not mid.is_quantified)
                    and not (mid.all_chars & atom.all_chars)
                    and not (mid.all_chars & prev_var.all_chars)
                    for mid in atoms[last_var_idx + 1 : i]
                )
                if not has_mid_barrier:
                    raise ValueError(
                        "Repeated variable-length tokens require a mutually disjoint fixed separator"
                    )
            last_var_idx = i

    return re.compile(cleaned, re.ASCII)


def compile_safe_flag_regex(pattern: str | None) -> re.Pattern[str] | None:
    """Compile bounded persisted masking rules, sharing work with prefix extraction."""
    if not pattern or len(pattern.strip()) > _MAX_REGEX_LEN:
        return None
    return _compile_persisted_rule(pattern.strip())


@functools.lru_cache(maxsize=128)
def _compile_persisted_rule(cleaned: str) -> re.Pattern[str] | None:
    """Compile persisted rules for masking. New writes use validate_safe_flag_regex.

    Before R11 the grammar also accepted line and string anchors. For those
    records, broaden matches to all locations instead of silently disabling
    protection when rendering a larger buffer. Never rewrite escaped literals
    or character classes, and validate the result under the current grammar.
    """
    try:
        if any(ch in cleaned for ch in "^$\\"):
            normalized = []
            in_class = False
            idx = 0
            while idx < len(cleaned):
                ch = cleaned[idx]
                idx += 1
                if ch == "\\" and idx < len(cleaned):
                    esc = cleaned[idx]
                    idx += 1
                    if in_class or esc not in "AZ":
                        normalized.append(ch + esc)
                    continue
                if ch == "[":
                    in_class = True
                elif ch == "]":
                    in_class = False
                elif not in_class and ch in "^$":
                    continue
                normalized.append(ch)
            cleaned = "".join(normalized)
        return validate_safe_flag_regex(cleaned)
    except (ValueError, re.error):
        return None


def build_flag_patterns(
    custom_regex: str | None = None,
    *,
    compiled_custom: re.Pattern[str] | None = None,
) -> tuple[re.Pattern[str], ...]:
    """Return ordered (optional custom, default...) compiled flag regexes."""
    if compiled_custom is not None:
        return (compiled_custom, *DEFAULT_FLAG_PATTERNS)
    if not custom_regex or not custom_regex.strip():
        return DEFAULT_FLAG_PATTERNS
    resolved = compile_safe_flag_regex(custom_regex)
    if resolved is not None:
        return (resolved, *DEFAULT_FLAG_PATTERNS)
    return DEFAULT_FLAG_PATTERNS


@functools.lru_cache(maxsize=128)
def extract_custom_brace_prefixes(pattern: str | None) -> tuple[str, ...]:
    """Extract lowercase literal pre-brace prefixes for normalized metadata key checks."""
    if not pattern or len(pattern.strip()) > _MAX_REGEX_LEN:
        return ()
    try:
        compiled = _compile_persisted_rule(pattern.strip())
        if compiled is None:
            return ()
        atoms = _parse_and_flatten_regex(compiled.pattern)
    except (ValueError, re.error):
        return ()

    brace_idx: int | None = None
    has_close_brace = False
    for idx, atom in enumerate(atoms):
        if (
            brace_idx is None
            and not atom.is_quantified
            and not atom.alt_branches
            and atom.all_chars == frozenset({"{",})
        ):
            brace_idx = idx
        elif (
            not atom.is_quantified
            and not atom.alt_branches
            and atom.all_chars == frozenset({"}",})
        ):
            has_close_brace = True

    if brace_idx is None or brace_idx == 0 or not has_close_brace:
        return ()

    prefixes: list[str] = [""]
    for atom in atoms[:brace_idx]:
        if atom.is_quantified or atom.is_char_class:
            return ()
        if atom.alt_branches:
            prefixes = [p + br.lower() for p in prefixes for br in atom.alt_branches]
        else:
            ch = next((c for c in atom.first_chars if c.islower() or not c.isalpha()), None)
            if ch is None:
                ch = next(iter(atom.first_chars))
            prefixes = [p + ch.lower() for p in prefixes]
        if len(prefixes) > _MAX_ALTERNATION_BRANCHES:
            return ()

    return tuple(p for p in prefixes if p)


def extract_custom_literal_prefixes(pattern: str | None) -> tuple[str, ...]:
    """Extract lowercase alphanumeric leading prefixes, skipping leading punctuation/underscores."""
    if not pattern or len(pattern.strip()) > _MAX_REGEX_LEN:
        return ()
    try:
        compiled = _compile_persisted_rule(pattern.strip())
        if compiled is None:
            return ()
        atoms = _parse_and_flatten_regex(compiled.pattern)
    except (ValueError, re.error):
        return ()

    prefixes: list[str] = [""]
    started_alnum = False
    for atom in atoms:
        if atom.is_anchor:
            continue
        if atom.is_quantified or atom.is_char_class:
            break
        if atom.alt_branches:
            next_prefixes: list[str] = []
            missing_alnum_branch = False
            for br in atom.alt_branches:
                clean_br = re.sub(r"[^a-z0-9]+", "", br.lower())
                if not clean_br:
                    missing_alnum_branch = True
                    break
                for p in prefixes:
                    next_prefixes.append(p + clean_br)
            if missing_alnum_branch or not next_prefixes:
                if started_alnum:
                    break
                return ()
            prefixes = next_prefixes
            started_alnum = True
        else:
            ch = next((c for c in atom.first_chars if c.islower() or not c.isalpha()), None)
            if ch is None:
                ch = next(iter(atom.first_chars))
            if ch.isascii() and ch.isalnum():
                prefixes = [p + ch.lower() for p in prefixes]
                started_alnum = True
            elif started_alnum:
                break
            else:
                continue
        if len(prefixes) > _MAX_ALTERNATION_BRANCHES:
            return ()

    seen: set[str] = set()
    out: list[str] = []
    for p in prefixes:
        if p and p not in seen:
            seen.add(p)
            out.append(p)
    return tuple(out)


_MASKED_FLAG_EXACT_RE = re.compile(r"^([A-Za-z0-9_\-]{1,32})\{\*\*\*REDACTED\*\*\*\}$")
_MASKED_IN_TEXT_RE = re.compile(r"[A-Za-z0-9_\-]{1,32}\{\*\*\*REDACTED\*\*\*\}")
# Sanitization of older filenames collapsed braces and asterisks into
# underscores. The retained prefix can survive in timeline and audit text
# even after the file has been deleted.
_LEGACY_FILENAME_MASK_RE = re.compile(r"[A-Za-z0-9_-]{1,32}?_REDACTED(?=[^A-Za-z0-9]|$)")


def with_legacy_masks(
    text: str, patterns: tuple[re.Pattern[str], ...],
) -> tuple[re.Pattern[str], ...]:
    """Include legacy spans in the same pass as unmodified literal and regex matches."""
    if "{***REDACTED***}" in text:
        patterns = (*patterns, _MASKED_IN_TEXT_RE)
    if "_REDACTED" in text:
        patterns = (*patterns, _LEGACY_FILENAME_MASK_RE)
    return patterns


def scrub_normalized_filename(name: str) -> str:
    """Recheck the final bounded filename after punctuation replacement."""
    return _LEGACY_FILENAME_MASK_RE.sub("REDACTED", name)


def scrub_masked_prebraces(
    text: str, *, allowed_prefixes: tuple[str, ...] = (),
) -> str:
    """Collapse unknown prefixes retained by older mask serializers."""
    if "{***REDACTED***}" not in text:
        return text
    return _MASKED_IN_TEXT_RE.sub(
        lambda m: mask_flag(m.group(), allowed_prefixes=allowed_prefixes), text
    )


def redact_matching_spans(
    text: str,
    patterns: tuple[re.Pattern[str], ...],
    *,
    allowed_prefixes: tuple[str, ...] = (),
    replacement: str | None = None,
    incomplete_from: int | None = None,
) -> str:
    """Merge original matches before replacing, including legacy masks.

    Sequential substitutions can invalidate a longer overlapping match,
    exposing the rest of the value. Keep one pending span per expression and
    fail closed on dense matches to bound output amplification and merge work.
    """
    patterns = with_legacy_masks(text, patterns)
    streams = (pat.finditer(text) for pat in patterns)
    matches = heapq.merge(*streams, key=lambda m: m.start())
    parts: list[str] = []
    cursor = 0
    start = end = 0

    def emit() -> None:
        parts.append(text[cursor:start])
        if replacement is not None:
            parts.append(replacement)
            return
        token = text[start:end]
        if token.endswith("_REDACTED") and _LEGACY_FILENAME_MASK_RE.fullmatch(token):
            parts.append("REDACTED")
            return
        # A legacy sentinel adjacent to arbitrary metadata may consume
        # preceding letters. Discard that context but retain a canonical
        # suffix only, never a dynamically derived prefix.
        if token.endswith("{***REDACTED***}"):
            for prefix in sorted(_CANONICAL_DEFAULT_FLAG_PREFIXES, key=len, reverse=True):
                tail = token[-len(prefix) - len("{***REDACTED***}"):]
                if tail.lower() == prefix.lower() + "{***redacted***}":
                    token = tail
                    break
        parts.append(mask_flag(token, allowed_prefixes=allowed_prefixes))

    for count, match in enumerate(matches, 1):
        if count > 16_384:
            return replacement or "***REDACTED***"
        if incomplete_from is not None and match.start() >= incomplete_from:
            if match.start() != incomplete_from or match.end() != len(text):
                break
        if match.start() < end:
            end = max(end, match.end())
            continue
        if end:
            emit()
            cursor = end
        start, end = match.span()
    if incomplete_from is not None and end < len(text):
        # Discard a complete match crossing the cut together with the
        # unfinished tail. Replacing it first could destroy the open prefix.
        if end > incomplete_from:
            incomplete_from = start
        elif end:
            emit()
            cursor = end
        parts.extend((text[cursor:incomplete_from], "[incomplete flag token redacted]"))
        return "".join(parts)
    if not end:
        return text
    emit()
    parts.append(text[end:])
    return "".join(parts)


def is_already_masked_flag(
    val: str,
    *,
    allowed_prefixes: frozenset[str] | tuple[str, ...] = (),
    custom_regex: str | None = None,
) -> bool:
    """Return True strictly for canonical masked sentinel strings emitted by ``mask_flag``."""
    cleaned = val.strip()
    if cleaned == "***REDACTED***":
        return True
    match = _MASKED_FLAG_EXACT_RE.fullmatch(cleaned)
    if match is None:
        return False
    lower_prefix = match.group(1).lower()
    if lower_prefix in _CANONICAL_DEFAULT_FLAG_PREFIXES:
        return True
    if allowed_prefixes and lower_prefix in {p.lower() for p in allowed_prefixes}:
        return True
    if custom_regex:
        lit_prefixes = extract_custom_brace_prefixes(custom_regex)
        if lower_prefix in {p.lower() for p in lit_prefixes}:
            return True
    return False


def mask_flag_for_challenge(val: str, *, custom_regex: str | None = None) -> str:
    """Mask a flag using canonical default prefixes plus any verified literal custom pre-brace prefixes."""
    allowed = extract_custom_brace_prefixes(custom_regex) if custom_regex else ()
    return mask_flag(val, allowed_prefixes=allowed)


def extract_flag_candidates(
    text: str,
    *,
    custom_regex: str | None = None,
    compiled_custom: re.Pattern[str] | None = None,
    limit: int = 50,
) -> list[str]:
    """Extract unique flag-like strings from bounded text (covers full 2 MB string scan window)."""
    if not text:
        return []
    sample = text[:_MAX_TEXT_SCAN_CHARS]
    resolved_pattern_str = custom_regex or (
        compiled_custom.pattern if compiled_custom is not None else None
    )
    allowed_prefixes = extract_custom_brace_prefixes(resolved_pattern_str)
    patterns = build_flag_patterns(custom_regex, compiled_custom=compiled_custom)

    found: list[str] = []
    seen: set[str] = set()
    for pat in patterns:
        for match in pat.finditer(sample):
            val = match.group(0).strip()
            if val and not is_already_masked_flag(val, allowed_prefixes=allowed_prefixes):
                if val not in seen:
                    seen.add(val)
                    found.append(val)
                    if len(found) >= limit:
                        return found
    return found


def redact_flags_in_text(
    text: str,
    *,
    custom_regex: str | None = None,
    compiled_custom: re.Pattern[str] | None = None,
    max_chars: int = _MAX_TEXT_SCAN_CHARS,
    incomplete_from: int | None = None,
) -> str:
    """Mask complete flag matches within bounded text and fail closed on cut trailing lines."""
    if not text:
        return text

    bounded_limit = max(1, min(max_chars, _MAX_TEXT_SCAN_CHARS))
    truncated = False
    if len(text) > bounded_limit:
        # Retain only complete newline-terminated lines inside the limit so cut lines
        # cannot split a fixed or unbounded flag across the truncation boundary.
        prefix = text[:bounded_limit]
        last_nl = prefix.rfind("\n")
        cleaned = prefix[: last_nl + 1] if last_nl != -1 else ""
        truncated = True
    else:
        cleaned = text

    if not cleaned:
        return _REDACT_LIMIT_NOTICE if truncated else cleaned

    resolved_pattern_str = custom_regex or (
        compiled_custom.pattern if compiled_custom is not None else None
    )
    allowed_prefixes = extract_custom_brace_prefixes(resolved_pattern_str)
    patterns = build_flag_patterns(custom_regex, compiled_custom=compiled_custom)

    cleaned = redact_matching_spans(
        cleaned, patterns, allowed_prefixes=allowed_prefixes,
        incomplete_from=None if truncated else incomplete_from,
    )
    if truncated:
        return cleaned + _REDACT_LIMIT_NOTICE
    return cleaned


def _unique_redacted_key(
    target: dict[Any, Any],
    key: Any,
    collision_next: dict[str, int] | None = None,
) -> Any:
    if key not in target:
        return key
    base = str(key)
    idx = collision_next.get(base, 2) if collision_next is not None else 2
    candidate = f"{base}#{idx}"
    while candidate in target:
        idx += 1
        candidate = f"{base}#{idx}"
    if collision_next is not None:
        collision_next[base] = idx + 1
    return candidate


def redact_flags_in_structure(
    obj: Any,
    *,
    custom_regex: str | None = None,
    compiled_custom: re.Pattern[str] | None = None,
    max_depth: int = _MAX_STRUCT_DEPTH,
    max_nodes: int = _MAX_STRUCT_NODES,
) -> Any:
    """Recursively mask flags across nested dict keys/values, lists, tuples, and strings."""
    resolved_custom = (
        compiled_custom if compiled_custom is not None else compile_safe_flag_regex(custom_regex)
    )
    limit_nodes = max(1, int(max_nodes))
    node_count = 0

    def _walk(val: Any, depth: int) -> Any:
        nonlocal node_count
        if node_count >= limit_nodes or depth > max_depth:
            return _STRUCT_LIMIT_NOTICE
        node_count += 1

        if isinstance(val, dict):
            if val and depth >= max_depth:
                return _STRUCT_LIMIT_NOTICE
            out: dict[Any, Any] = {}
            collision_next: dict[str, int] = {}
            for raw_k, raw_v in val.items():
                if node_count >= limit_nodes or (node_count + 1 >= limit_nodes):
                    out[_unique_redacted_key(out, "__truncated__", collision_next)] = _STRUCT_LIMIT_NOTICE
                    break
                node_count += 1
                if isinstance(raw_k, str):
                    red_k: Any = redact_flags_in_text(raw_k, compiled_custom=resolved_custom)
                elif raw_k is None or isinstance(raw_k, (bool, int, float)):
                    red_k = raw_k
                else:
                    red_k = redact_flags_in_text(str(raw_k), compiled_custom=resolved_custom)
                unique_k = _unique_redacted_key(out, red_k, collision_next)
                out[unique_k] = _walk(raw_v, depth + 1)
            return out
        if isinstance(val, (list, tuple)):
            if val and depth >= max_depth:
                return _STRUCT_LIMIT_NOTICE
            out_list: list[Any] = []
            for item in val:
                if node_count >= limit_nodes:
                    out_list.append(_STRUCT_LIMIT_NOTICE)
                    break
                out_list.append(_walk(item, depth + 1))
            return out_list
        if isinstance(val, str):
            return redact_flags_in_text(val, compiled_custom=resolved_custom)
        return val

    return _walk(obj, 0)
