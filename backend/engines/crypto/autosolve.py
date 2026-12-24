"""Bounded multi-layer AutoSolve engine with explicit verification status and reasoning."""

from __future__ import annotations

import base64
import time
from dataclasses import dataclass
from typing import Any

from engines.crypto.classical import (
    affine_bruteforce,
    atbash_transform,
    caesar_bruteforce,
    morse_transform,
    rail_fence_bruteforce,
)
from engines.crypto.encodings import apply_encoding_step
from engines.crypto.frequency import score_english_text, shannon_entropy
from engines.crypto.xor import parse_input_bytes, single_byte_xor_sweep
from engines.flags import extract_flag_candidates

_MAX_AUTOSOLVE_INPUT = 8_192
_MAX_STATE_CHARS = 8_192
_SCORE_PREFIX_LEN = 1_024
_MAX_VISITED_STATES = 96
_MAX_EXPANDED_STATES = 24
_BEAM_WIDTH = 8
_LOSSLESS_BEAM_SLOTS = 4
_LOSSLESS_DECODER_OPS: frozenset[str] = frozenset(
    {
        "hex_decode",
        "base64_decode",
        "base64url_decode",
        "base32_decode",
        "zlib_base64_decode",
        "url_decode",
        "html_decode",
        "ascii85_decode",
        "base58_decode",
        "binary_decode",
        "octal_decode",
        "decimal_decode",
    }
)
# Cooperative inter-step budget check (per-step work is bounded to a few ms by _SCORE_PREFIX_LEN and _MAX_STATE_CHARS).
_COOPERATIVE_BUDGET_SECONDS = 2.0


@dataclass(frozen=True)
class _SearchState:
    text: str
    steps: tuple[str, ...]
    reasoning: tuple[str, ...]
    score: float
    flag_matches: tuple[str, ...]
    is_lossless: bool = False


def _looks_like_hex(text: str) -> bool:
    cleaned = text.strip()
    if cleaned.startswith(("0x", "0X")):
        cleaned = cleaned[2:]
    cleaned = cleaned.replace(" ", "").replace("\n", "")
    return len(cleaned) >= 6 and len(cleaned) % 2 == 0 and all(
        c in "0123456789abcdefABCDEF" for c in cleaned
    )


def _looks_like_binary(text: str) -> bool:
    cleaned = text.strip().replace(" ", "")
    return len(cleaned) >= 16 and len(cleaned) % 8 == 0 and all(c in "01" for c in cleaned)


def _looks_like_octal(text: str) -> bool:
    tokens = text.strip().split()
    if len(tokens) < 4:
        return False
    for tok in tokens:
        if not (2 <= len(tok) <= 3 and all("0" <= c <= "7" for c in tok)):
            return False
        if int(tok, 8) > 255:
            return False
    return True


def _looks_like_decimal(text: str) -> bool:
    tokens = text.strip().split()
    if len(tokens) < 4:
        return False
    for tok in tokens:
        if not (1 <= len(tok) <= 3 and tok.isascii() and tok.isdigit()):
            return False
        if int(tok, 10) > 255:
            return False
    return True


def _looks_like_morse(text: str) -> bool:
    cleaned = text.strip()
    return len(cleaned) >= 5 and all(c in ".-/ \t\n" for c in cleaned) and any(
        c in ".-" for c in cleaned
    )


def _expand_state(text: str, *, depth: int, deadline: float) -> tuple[list[tuple[str, str, str]], bool]:
    """Generate plausible next (step_name, transformed_text, rationale) transitions."""
    transitions: list[tuple[str, str, str]] = []
    stripped = text.strip()
    if not stripped:
        return transitions, False

    def _over_budget() -> bool:
        return time.perf_counter() >= deadline

    # 1. Deterministic encoding/format decoders
    encoding_checks: list[tuple[str, str]] = [
        ("hex_decode", "Input matches even-length hexadecimal alphabet; decoded hex bytes."),
        ("base64_decode", "Input matches Base64 alphabet/padding; decoded Base64 payload."),
        ("base64url_decode", "Input matches URL-safe Base64 alphabet; decoded Base64URL payload."),
        ("base32_decode", "Input matches RFC 4648 Base32 alphabet; decoded Base32 payload."),
        ("zlib_base64_decode", "Input matches zlib-compressed Base64 stream; decompressed safely."),
        ("url_decode", "Input contains percent-encoded sequences (%XX); URL-decoded."),
        ("html_decode", "Input contains HTML character entities; HTML-unescaped."),
        ("ascii85_decode", "Decoded Ascii85 representation."),
        ("base58_decode", "Decoded Bitcoin Base58 representation."),
    ]
    if _looks_like_binary(stripped):
        encoding_checks.insert(0, ("binary_decode", "Input consists of 8-bit binary groups; converted to bytes."))
    if _looks_like_octal(stripped):
        encoding_checks.insert(0, ("octal_decode", "Input consists of space-separated octal byte codes; converted to bytes."))
    if _looks_like_decimal(stripped):
        encoding_checks.insert(0, ("decimal_decode", "Input consists of space-separated decimal byte values; converted to bytes."))
    if _looks_like_morse(stripped):
        try:
            decoded_morse = morse_transform(stripped, decrypt=True)
            transitions.append(
                ("morse_decode", decoded_morse[:_MAX_STATE_CHARS], "Input uses dots/dashes (.-/); decoded International Morse.")
            )
        except Exception:
            pass

    for op, reason in encoding_checks:
        if _over_budget():
            return transitions, True
        if op == "url_decode" and "%" not in stripped:
            continue
        if op == "html_decode" and "&" not in stripped:
            continue
        if op == "hex_decode" and not _looks_like_hex(stripped):
            continue
        try:
            res = apply_encoding_step(stripped, op)[:_MAX_STATE_CHARS]
            if (
                res
                and res != stripped
                and sum(1 for c in res[:_SCORE_PREFIX_LEN] if 32 <= ord(c) <= 126 or c in "\n\r\t")
                / max(len(res[:_SCORE_PREFIX_LEN]), 1)
                >= 0.75
            ):
                transitions.append((op, res, reason))
        except Exception:
            continue

    if _over_budget():
        return transitions, True

    # 2. Fast classical transforms (translation tables)
    for op, reason in (
        ("rot13", "Applied ROT13 letter rotation; evaluating English frequency & flag patterns."),
        ("rot47", "Applied ROT47 printable ASCII rotation."),
    ):
        try:
            res = apply_encoding_step(stripped, op)[:_MAX_STATE_CHARS]
            if res != stripped:
                transitions.append((op, res, reason))
        except Exception:
            pass

    try:
        atb = atbash_transform(stripped)[:_MAX_STATE_CHARS]
        if atb != stripped:
            transitions.append(("atbash", atb, "Applied Atbash A↔Z mirror substitution."))
    except Exception:
        pass

    try:
        top_caesar = caesar_bruteforce(stripped, score_prefix_len=_SCORE_PREFIX_LEN)[0]
        if top_caesar["shift"] != 13 and top_caesar["output"] != stripped:
            transitions.append(
                (
                    f"caesar(shift={top_caesar['shift']})",
                    top_caesar["output"][:_MAX_STATE_CHARS],
                    f"Caesar shift {top_caesar['shift']} scored lowest English chi-squared ({top_caesar['chi_squared']}).",
                )
            )
    except Exception:
        pass

    if _over_budget():
        return transitions, True

    try:
        top_rail = rail_fence_bruteforce(stripped, max_rails=6, score_prefix_len=_SCORE_PREFIX_LEN)[0]
        if top_rail["output"] != stripped:
            transitions.append(
                (
                    f"rail_fence(rails={top_rail['rails']})",
                    top_rail["output"][:_MAX_STATE_CHARS],
                    f"Rail Fence with {top_rail['rails']} rails improved English score to {top_rail['printable_score']}.",
                )
            )
    except Exception:
        pass

    # Affine 312-key sweep uses bounded prefix scoring and is limited to early beam layers
    if depth <= 2 and any("a" <= ch <= "z" or "A" <= ch <= "Z" for ch in stripped[:_SCORE_PREFIX_LEN]):
        if _over_budget():
            return transitions, True
        try:
            top_aff = affine_bruteforce(stripped, top_k=1, score_prefix_len=_SCORE_PREFIX_LEN)[0]
            if top_aff["output"] != stripped and not (top_aff["a"] == 1 and top_aff["b"] == 0):
                transitions.append(
                    (
                        f"affine(a={top_aff['a']},b={top_aff['b']})",
                        top_aff["output"][:_MAX_STATE_CHARS],
                        f"Affine key (a={top_aff['a']}, b={top_aff['b']}) minimized chi-squared ({top_aff['chi_squared']}).",
                    )
                )
        except Exception:
            pass

    if _over_budget():
        return transitions, True

    # 3. Single-byte XOR over raw hex bytes, Base64-decoded bytes, or UTF-8 bytes
    # Always pass include_full_output=True and advance using output_full (NOT truncated 512-char output_preview).
    if _looks_like_hex(stripped):
        try:
            raw_hex = parse_input_bytes(stripped, "hex")
            best_xor = single_byte_xor_sweep(
                raw_hex,
                top_k=2,
                score_prefix_len=_SCORE_PREFIX_LEN,
                include_full_output=True,
            )
            for item in best_xor:
                if item["printable_ratio"] >= 0.85:
                    full_out = str(item.get("output_full", item["output_preview"]))[:_MAX_STATE_CHARS]
                    transitions.append(
                        (
                            f"xor_single_byte({item['key_hex']})",
                            full_out,
                            f"Single-byte XOR key {item['key_hex']} on hex payload achieved {item['printable_score']}/100 plaintext score.",
                        )
                    )
        except Exception:
            pass
    elif len(stripped) >= 6:
        try:
            best_xor = single_byte_xor_sweep(
                stripped.encode("latin-1", errors="ignore"),
                top_k=1,
                score_prefix_len=_SCORE_PREFIX_LEN,
                include_full_output=True,
            )
            for item in best_xor:
                if item["key_byte"] != 0 and item["printable_ratio"] >= 0.9:
                    full_out = str(item.get("output_full", item["output_preview"]))[:_MAX_STATE_CHARS]
                    transitions.append(
                        (
                            f"xor_single_byte({item['key_hex']})",
                            full_out,
                            f"Single-byte XOR key {item['key_hex']} produced printable output ({item['printable_score']}/100).",
                        )
                    )
        except Exception:
            pass

    compact_b64 = "".join(stripped.split())
    if not _over_budget() and len(compact_b64) >= 8 and len(compact_b64) % 4 == 0:
        try:
            raw_b64 = base64.b64decode(compact_b64, validate=True)
            if raw_b64:
                best_b64_xor = single_byte_xor_sweep(
                    raw_b64,
                    top_k=2,
                    score_prefix_len=_SCORE_PREFIX_LEN,
                    include_full_output=True,
                )
                for item in best_b64_xor:
                    if item["key_byte"] != 0 and item["printable_ratio"] >= 0.85:
                        full_out = str(item.get("output_full", item["output_preview"]))[:_MAX_STATE_CHARS]
                        transitions.append(
                            (
                                f"base64_decode -> xor_single_byte({item['key_hex']})",
                                full_out,
                                f"Base64 decoded binary payload and applied single-byte XOR {item['key_hex']} ({item['printable_score']}/100).",
                            )
                        )
        except Exception:
            pass

    return transitions, _over_budget()


def _select_next_frontier(next_layer: list[_SearchState]) -> list[_SearchState]:
    """Select bounded beam frontier with reserved slots for verified flags and lossless decoders."""
    if not next_layer:
        return []
    selected: list[_SearchState] = []
    seen_texts: set[str] = set()

    flag_states = sorted(
        (s for s in next_layer if s.flag_matches),
        key=lambda s: s.score,
        reverse=True,
    )
    for st in flag_states[:2]:
        if st.text not in seen_texts:
            selected.append(st)
            seen_texts.add(st.text)

    lossless_states = sorted(
        (s for s in next_layer if s.is_lossless and not s.flag_matches),
        key=lambda s: (s.score, -len(s.steps)),
        reverse=True,
    )
    for st in lossless_states:
        if len(selected) >= min(_BEAM_WIDTH, 2 + _LOSSLESS_BEAM_SLOTS):
            break
        if st.text not in seen_texts:
            selected.append(st)
            seen_texts.add(st.text)

    remaining_states = sorted(
        next_layer,
        key=lambda s: (len(s.flag_matches) > 0, s.score),
        reverse=True,
    )
    for st in remaining_states:
        if len(selected) >= _BEAM_WIDTH:
            break
        if st.text not in seen_texts:
            selected.append(st)
            seen_texts.add(st.text)

    return selected


def run_autosolve(
    text: str,
    *,
    custom_flag_regex: str | None = None,
    max_depth: int = 4,
) -> dict[str, Any]:
    """Run bounded beam search over encodings, classical ciphers, and single-byte XOR.

    Never claims verified recovery unless a decoded state matches the challenge/default flag pattern.
    """
    if len(text) > _MAX_AUTOSOLVE_INPUT:
        raise ValueError(
            f"AutoSolve input exceeds maximum of {_MAX_AUTOSOLVE_INPUT} characters"
        )
    depth_limit = max(1, min(int(max_depth), 5))
    cleaned = text.strip()
    if not cleaned:
        raise ValueError("Input text for AutoSolve cannot be empty")

    start = time.perf_counter()
    deadline = start + _COOPERATIVE_BUDGET_SECONDS
    expanded_states = 0
    budget_exhausted = False

    _, init_score = score_english_text(cleaned[:_SCORE_PREFIX_LEN])
    visited: set[str] = {cleaned}
    frontier: list[_SearchState] = [
        _SearchState(
            text=cleaned,
            steps=(),
            reasoning=(),
            score=init_score,
            flag_matches=tuple(extract_flag_candidates(cleaned, custom_regex=custom_flag_regex)),
        )
    ]
    all_candidates: list[_SearchState] = []

    for depth in range(1, depth_limit + 1):
        if expanded_states >= _MAX_EXPANDED_STATES or time.perf_counter() >= deadline:
            budget_exhausted = True
            break
        next_layer: list[_SearchState] = []
        for state in frontier:
            if (
                len(visited) >= _MAX_VISITED_STATES
                or expanded_states >= _MAX_EXPANDED_STATES
                or time.perf_counter() >= deadline
            ):
                budget_exhausted = True
                break
            expanded_states += 1
            expanded_transitions, timed_out = _expand_state(state.text, depth=depth, deadline=deadline)
            for step_name, next_text, rationale in expanded_transitions:
                bounded_next = next_text[:_MAX_STATE_CHARS]
                if bounded_next in visited or len(visited) >= _MAX_VISITED_STATES:
                    continue
                visited.add(bounded_next)
                flags = tuple(extract_flag_candidates(bounded_next, custom_regex=custom_flag_regex))
                _, base_score = score_english_text(bounded_next[:_SCORE_PREFIX_LEN])
                # Boost verified flag regex matches strictly above unverified heuristics
                total_score = round(base_score + (60.0 if flags else 0.0) - len(state.steps) * 0.5, 2)
                cand = _SearchState(
                    text=bounded_next,
                    steps=(*state.steps, step_name),
                    reasoning=(*state.reasoning, rationale),
                    score=total_score,
                    flag_matches=flags,
                    is_lossless=(step_name in _LOSSLESS_DECODER_OPS),
                )
                all_candidates.append(cand)
                next_layer.append(cand)
            if timed_out:
                budget_exhausted = True
                break
        frontier = _select_next_frontier(next_layer)
        if not frontier or budget_exhausted:
            break

    all_candidates.sort(key=lambda s: (len(s.flag_matches) > 0, s.score), reverse=True)
    top = all_candidates[:12]
    verified_recovery = any(len(c.flag_matches) > 0 for c in top)

    serialized = []
    for idx, c in enumerate(top, start=1):
        chi, pscore = score_english_text(c.text[:_SCORE_PREFIX_LEN])
        serialized.append(
            {
                "rank": idx,
                "steps": list(c.steps),
                "reasoning": list(c.reasoning),
                "output_text": c.text[:4096],
                "output_length": len(c.text),
                "output_truncated": len(c.text) > 4096,
                "entropy": shannon_entropy(c.text[:4096]),
                "chi_squared": chi,
                "printable_score": pscore,
                "verified_flag_match": len(c.flag_matches) > 0,
                "verification_status": (
                    "verified_flag_pattern" if c.flag_matches else "unverified_heuristic_candidate"
                ),
                "matched_flags": list(c.flag_matches),
            }
        )

    if verified_recovery:
        verification_notice = (
            "Verified flag pattern match found in one or more transformation chains. "
            "Inspect the step trace and confirm the candidate flag in the challenge workspace."
        )
    else:
        verification_notice = (
            "UNVERIFIED SUGGESTIONS ONLY: No candidate matched an expected flag pattern. "
            "Results below are ranked strictly by plaintext heuristics (printable ASCII & English chi-squared) "
            "and require manual verification."
        )

    return {
        "verified_recovery": verified_recovery,
        "verification_notice": verification_notice,
        "states_explored": len(visited),
        "states_expanded": expanded_states,
        "budget_exhausted": budget_exhausted,
        "max_depth": depth_limit,
        "candidates": serialized,
        "explanation": (
            "Executes a bounded beam search across reversible lossless encodings "
            "(Base64/32/58/Hex/Binary/Octal/Decimal/Zlib with dedicated lossless beam slots), "
            "classical ciphers (ROT13/ROT47/Caesar/Atbash/Affine/Rail Fence/Morse), and single-byte XOR, "
            "preserving full decoded text up to 8,192 characters for flag verification."
        ),
        "limitations": (
            f"Input capped at {_MAX_AUTOSOLVE_INPUT} chars; heuristics scored on {_SCORE_PREFIX_LEN}-char prefix; "
            f"search capped at {_MAX_EXPANDED_STATES} expanded states / {_MAX_VISITED_STATES} visited states "
            f"with a cooperative {_COOPERATIVE_BUDGET_SECONDS}s inter-step budget check."
        ),
    }
