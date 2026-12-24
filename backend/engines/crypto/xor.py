"""XOR cryptanalysis: single-byte sweep, repeating-key Hamming breaker, and crib dragging."""

from __future__ import annotations

import base64
import re
import time
from typing import Any

from engines.crypto.frequency import score_english_text
from engines.flags import extract_flag_candidates

_SCORE_PREFIX_BYTES = 1_024
_PREVIEW_CHARS = 512
_MAX_FULL_OUTPUT_CHARS = 8_192
_MAX_REPEATING_KEY_BREAK_BYTES = 8_192
# Cooperative wall-clock budget for the synchronous repeating-key breaker (P6A-CLEAN-02). Checked between
# key-byte column solves; at least one complete best-ranked key-size candidate is always produced.
_REPEATING_KEY_BREAK_BUDGET_SECONDS = 1.0
_MAX_CRIB_DRAG_BYTES = 8_192
_MAX_CRIB_BYTES = 256
_MAX_CRIB_SCORED_CANDIDATES = 512
_MAX_CRIB_RETURNED_MATCHES = 30
_MAX_PER_PATTERN_PRIMARY_WINDOWS = 3

_PRINTABLE_BYTE_SET = frozenset(range(32, 127)) | {9, 10, 13}
_CTF_TOKEN_WS_BYTE_SET = (
    frozenset(
        list(range(65, 91))
        + list(range(97, 123))
        + list(range(48, 58))
        + [9, 10, 13, 32]
    )
    | frozenset(b"{}_-")
)
_SAFE_PUNCT_BYTE_SET = frozenset(b".,!?:;/'\"()")
_NON_PRINTABLE_BYTES = bytes(b for b in range(256) if b not in _PRINTABLE_BYTE_SET)
_NON_CTF_TOKEN_WS_BYTES = bytes(b for b in range(256) if b not in _CTF_TOKEN_WS_BYTE_SET)
_NON_SAFE_PUNCT_BYTES = bytes(b for b in range(256) if b not in _SAFE_PUNCT_BYTE_SET)


def parse_input_bytes(data: str, input_format: str = "hex") -> bytes:
    """Parse hex, base64, or UTF-8 text into raw bytes."""
    fmt = input_format.strip().lower()
    if fmt == "hex":
        cleaned = data.strip()
        if cleaned.startswith(("0x", "0X")):
            cleaned = cleaned[2:]
        cleaned = re.sub(r"[\s:\\-]+", "", cleaned)
        if not cleaned:
            return b""
        return bytes.fromhex(cleaned)
    if fmt == "base64":
        cleaned = re.sub(r"\s+", "", data)
        if not cleaned:
            return b""
        padded = cleaned + ("=" * ((4 - len(cleaned) % 4) % 4))
        return base64.b64decode(padded, validate=True)
    if fmt == "utf8":
        return data.encode("utf-8")
    raise ValueError(f"Unsupported input_format: {input_format!r}")


def _decode_preview(raw: bytes) -> str:
    return raw.decode("utf-8", errors="replace")


def _xor_column_english_score(xored: bytes) -> tuple[float, float, float]:
    """Score byte slice as English plaintext -> (printable_score, chi_squared, printable_ratio)."""
    n = len(xored)
    if n == 0:
        return 0.0, 1_000_000.0, 0.0
    printable = sum(1 for b in xored if 32 <= b <= 126 or b in (9, 10, 13))
    printable_ratio = printable / n
    if printable_ratio < 0.7:
        return round(printable_ratio * 15.0, 2), 50_000.0, printable_ratio
    spaces = sum(1 for b in xored if b == 32)
    letters = sum(1 for b in xored if 65 <= b <= 90 or 97 <= b <= 122)
    bad_symbols = sum(
        1
        for b in xored
        if not (65 <= b <= 90 or 97 <= b <= 122 or 48 <= b <= 57 or b in b" \n\r\t.,;:!?'-_/{}()")
    )
    preview = _decode_preview(xored)
    chi, base = score_english_text(preview)
    space_bonus = min(15.0, (spaces / n) * 80.0)
    letter_bonus = (letters / n) * 15.0
    total_score = round(base + space_bonus + letter_bonus - (bad_symbols / n) * 40.0, 2)
    return total_score, chi, printable_ratio


def single_byte_xor_sweep(
    data: bytes,
    top_k: int = 10,
    *,
    score_prefix_len: int = _SCORE_PREFIX_BYTES,
    include_full_output: bool = False,
    custom_flag_regex: str | None = None,
) -> list[dict[str, Any]]:
    """Test all 256 1-byte XOR keys on a bounded prefix, then decode full payload for top winners."""
    if not data:
        raise ValueError("Input ciphertext bytes cannot be empty")
    sample = data[:score_prefix_len]
    scored: list[tuple[float, float, int, float]] = []
    for key in range(256):
        sample_xored = bytes(b ^ key for b in sample)
        pscore, chi, printable_ratio = _xor_column_english_score(sample_xored)
        scored.append((-pscore, chi, key, printable_ratio))
    scored.sort(key=lambda item: (item[0], item[1], item[2]))

    results: list[dict[str, Any]] = []
    for neg_pscore, chi, key, sample_printable_ratio in scored[:top_k]:
        full_xored = bytes(b ^ key for b in data[:_MAX_FULL_OUTPUT_CHARS])
        full_text = _decode_preview(full_xored)
        if len(data) > len(sample):
            full_printable = sum(1 for b in full_xored if 32 <= b <= 126 or b in (9, 10, 13))
            printable_ratio = full_printable / max(len(full_xored), 1)
        else:
            printable_ratio = sample_printable_ratio
        preview = full_text[:_PREVIEW_CHARS]
        preview_truncated = len(data) > _MAX_FULL_OUTPUT_CHARS or len(full_text) > _PREVIEW_CHARS
        entry: dict[str, Any] = {
            "key_byte": key,
            "key_hex": f"0x{key:02x}",
            "key_char": chr(key) if 32 <= key <= 126 else ".",
            "printable_ratio": round(printable_ratio, 3),
            "printable_score": -neg_pscore,
            "chi_squared": chi,
            "output_preview": preview,
            "preview_length": len(preview),
            "output_length": len(data) if len(data) > _MAX_FULL_OUTPUT_CHARS else len(full_text),
            "output_truncated": preview_truncated,
            "matched_flags": extract_flag_candidates(full_text, custom_regex=custom_flag_regex),
            "output_hex": full_xored[:256].hex(),
        }
        if include_full_output:
            entry["output_full"] = full_text[:_MAX_FULL_OUTPUT_CHARS]
        results.append(entry)
    return results


def repeating_key_xor(data: bytes, key: bytes) -> bytes:
    """XOR data cyclically with a multi-byte key."""
    if not key:
        raise ValueError("XOR key cannot be empty")
    klen = len(key)
    return bytes(b ^ key[i % klen] for i, b in enumerate(data))


def _hamming_distance(a: bytes, b: bytes) -> int:
    return sum((x ^ y).bit_count() for x, y in zip(a, b))


def break_repeating_key_xor(
    data: bytes,
    min_keysize: int = 2,
    max_keysize: int = 24,
    time_budget_seconds: float | None = None,
    custom_flag_regex: str | None = None,
) -> dict[str, Any]:
    """Estimate repeating-key XOR length via normalized Hamming distance and solve transposed blocks.

    Bounded by a cooperative monotonic time budget (default ``_REPEATING_KEY_BREAK_BUDGET_SECONDS``):
    candidate key sizes are solved in Hamming-rank order and, once the budget is spent, remaining key
    sizes are skipped and ``budget_exhausted``/``truncated`` are reported. The first candidate is always
    completed so a best-effort result exists.
    """
    budget = (
        _REPEATING_KEY_BREAK_BUDGET_SECONDS if time_budget_seconds is None else max(0.0, time_budget_seconds)
    )
    deadline = time.monotonic() + budget
    if len(data) < 8:
        raise ValueError("Repeating-key XOR analysis requires at least 8 bytes")
    if len(data) > _MAX_REPEATING_KEY_BREAK_BYTES:
        raise ValueError(
            f"Repeating-key XOR analysis exceeds maximum of {_MAX_REPEATING_KEY_BREAK_BYTES} decoded bytes"
        )
    upper = min(max_keysize, max(min_keysize, len(data) // 2))
    keysize_scores: list[dict[str, Any]] = []

    for ks in range(min_keysize, upper + 1):
        blocks = [data[i : i + ks] for i in range(0, len(data) - ks + 1, ks)][:16]
        if len(blocks) < 2:
            continue
        distances = []
        for i in range(len(blocks) - 1):
            distances.append(_hamming_distance(blocks[i], blocks[i + 1]) / ks)
        avg_norm = sum(distances) / len(distances)
        keysize_scores.append({"keysize": ks, "normalized_hamming": round(avg_norm, 4)})

    keysize_scores.sort(key=lambda s: (s["normalized_hamming"], s["keysize"]))
    score_by_ks = {s["keysize"]: s["normalized_hamming"] for s in keysize_scores}
    selected_sizes: list[int] = []
    seen_ks: set[int] = set()
    for entry in keysize_scores[:6]:
        ks = entry["keysize"]
        # Always include prime/small divisors of top Hamming candidates so multiples don't crowd out the fundamental period
        for d in range(min_keysize, ks + 1):
            if ks % d == 0 and d in score_by_ks and d not in seen_ks:
                seen_ks.add(d)
                selected_sizes.append(d)
        if ks not in seen_ks:
            seen_ks.add(ks)
            selected_sizes.append(ks)
    selected_sizes = selected_sizes[:10]

    candidates: list[dict[str, Any]] = []
    budget_exhausted = False
    for ks in selected_sizes:
        key_bytes = bytearray()
        aborted = False
        for offset in range(ks):
            if candidates and time.monotonic() >= deadline:
                aborted = True
                break
            block = data[offset::ks]
            best = single_byte_xor_sweep(block, top_k=1)[0]
            key_bytes.append(best["key_byte"])
        if aborted:
            budget_exhausted = True
            break
        recovered_key = bytes(key_bytes)
        pt = repeating_key_xor(data, recovered_key)
        preview = _decode_preview(pt)
        out_preview = preview[:2048]
        chi, score = score_english_text(preview[:_SCORE_PREFIX_BYTES])
        candidates.append(
            {
                "keysize": ks,
                "normalized_hamming": score_by_ks[ks],
                "key_hex": recovered_key.hex(),
                "key_utf8": _decode_preview(recovered_key),
                "printable_score": score,
                "chi_squared": chi,
                "output_preview": out_preview,
                "preview_length": len(out_preview),
                "output_length": len(preview),
                "output_truncated": len(preview) > 2048,
                "matched_flags": extract_flag_candidates(preview, custom_regex=custom_flag_regex),
                "output_hex": pt[:512].hex(),
            }
        )

    # Strong Occam preference for shorter keysize so overfitted noisy multiples never beat the true period
    candidates.sort(key=lambda c: (-(c["printable_score"] - 0.8 * c["keysize"]), c["chi_squared"]))
    return {
        "best": candidates[0] if candidates else None,
        "keysize_estimates": keysize_scores[:8],
        "candidates": candidates,
        "budget_exhausted": budget_exhausted,
        "truncated": budget_exhausted,
        "keysizes_planned": len(selected_sizes),
        "keysizes_evaluated": len(candidates),
    }


def xor_crib_drag(
    ciphertext_a: bytes,
    crib: bytes,
    ciphertext_b: bytes | None = None,
) -> dict[str, Any]:
    """Slide a known/suspected plaintext crib across C1 or (C1 ^ C2) for key/plaintext recovery.

    Printable windows (>= 75% printable ASCII including tab/LF/CR) are pre-ranked using a fast
    byte-class heuristic favoring alphanumeric text, whitespace, CTF token delimiters ({}_-),
    benign prose punctuation, and symbol diversity over noisy punctuation-only ties, then selected
    via three-tier occurrence-rank reservation (1st distinct pattern occurrence, 2nd/3rd occurrences,
    4th+ backfill) before capping full English scoring at ``_MAX_CRIB_SCORED_CANDIDATES`` (512) and
    returned matches at ``_MAX_CRIB_RETURNED_MATCHES`` (30). Limitation: if more than 512 genuinely
    distinct printable patterns appear, lower-ranked distinct patterns may be omitted from full
    scoring; ``total_printable_windows``, ``scored_candidates``, ``candidates_truncated``, and
    ``matches_truncated`` disclose any omission explicitly.
    """
    if not ciphertext_a:
        raise ValueError("Primary ciphertext cannot be empty")
    if len(ciphertext_a) > _MAX_CRIB_DRAG_BYTES or (
        ciphertext_b is not None and len(ciphertext_b) > _MAX_CRIB_DRAG_BYTES
    ):
        raise ValueError(
            f"XOR crib drag ciphertext exceeds maximum of {_MAX_CRIB_DRAG_BYTES} decoded bytes"
        )
    if not crib:
        raise ValueError("Crib cannot be empty")
    if len(crib) > _MAX_CRIB_BYTES:
        raise ValueError(f"XOR crib exceeds maximum of {_MAX_CRIB_BYTES} bytes")

    if ciphertext_b:
        length = min(len(ciphertext_a), len(ciphertext_b))
        target = bytes(ciphertext_a[i] ^ ciphertext_b[i] for i in range(length))
        mode_desc = "C1 ^ C2 (two-time pad crib drag)"
    else:
        target = ciphertext_a
        mode_desc = "C1 ^ crib (direct key-fragment extraction)"

    if len(crib) > len(target):
        raise ValueError("Crib is longer than target ciphertext")

    raw_windows: list[tuple[float, float, int, bytes, float]] = []
    crib_len = len(crib)
    div_norm = min(crib_len, 26)
    for offset in range(len(target) - crib_len + 1):
        window = target[offset : offset + crib_len]
        xored = bytes(w ^ c for w, c in zip(window, crib))
        printable = len(xored.translate(None, _NON_PRINTABLE_BYTES))
        ratio = printable / crib_len
        if ratio >= 0.75:
            token_ws = len(xored.translate(None, _NON_CTF_TOKEN_WS_BYTES))
            safe_punct = len(xored.translate(None, _NON_SAFE_PUNCT_BYTES))
            noisy_punct = max(0, printable - token_ws - safe_punct)
            noisy_ratio = noisy_punct / crib_len
            distinct_ratio = len(set(xored)) / div_norm
            pre_rank = (
                (2.0 * ratio)
                + (1.5 * (token_ws / crib_len))
                + (0.4 * (safe_punct / crib_len))
                - (1.2 * noisy_ratio)
                + (0.35 * distinct_ratio)
            )
            raw_windows.append((pre_rank, round(ratio, 3), offset, xored, noisy_ratio))

    raw_windows.sort(key=lambda item: (-item[0], -item[1], item[2]))
    total_printable_windows = len(raw_windows)

    first_occurrence_windows: list[tuple[float, float, int, bytes, float]] = []
    second_third_occurrence_windows: list[tuple[float, float, int, bytes, float]] = []
    overflow_windows: list[tuple[float, float, int, bytes, float]] = []
    pre_pattern_counts: dict[bytes, int] = {}
    for win in raw_windows:
        xored_bytes = win[3]
        seen_count = pre_pattern_counts.get(xored_bytes, 0)
        if seen_count == 0:
            first_occurrence_windows.append(win)
        elif seen_count < _MAX_PER_PATTERN_PRIMARY_WINDOWS:
            second_third_occurrence_windows.append(win)
        else:
            overflow_windows.append(win)
        pre_pattern_counts[xored_bytes] = seen_count + 1

    selected_windows = (
        first_occurrence_windows + second_third_occurrence_windows + overflow_windows
    )[:_MAX_CRIB_SCORED_CANDIDATES]
    scored_candidates = len(selected_windows)
    candidates_truncated = total_printable_windows > _MAX_CRIB_SCORED_CANDIDATES

    scored_hits: list[tuple[tuple[float, float, int], bytes, dict[str, Any]]] = []
    for _, ratio, offset, xored, noisy_ratio in selected_windows:
        preview = _decode_preview(xored)
        _, pscore = score_english_text(preview)
        hit = {
            "offset": offset,
            "printable_ratio": ratio,
            "printable_score": pscore,
            "recovered_text": preview,
            "recovered_hex": xored.hex(),
        }
        sort_key = (-ratio, -(pscore - 30.0 * noisy_ratio), offset)
        scored_hits.append((sort_key, xored, hit))

    scored_hits.sort(key=lambda item: item[0])
    first_occurrence_hits: list[dict[str, Any]] = []
    second_third_occurrence_hits: list[dict[str, Any]] = []
    overflow_hits: list[dict[str, Any]] = []
    hit_pattern_counts: dict[bytes, int] = {}
    for _, xored_bytes, hit in scored_hits:
        seen_count = hit_pattern_counts.get(xored_bytes, 0)
        if seen_count == 0:
            first_occurrence_hits.append(hit)
        elif seen_count < _MAX_PER_PATTERN_PRIMARY_WINDOWS:
            second_third_occurrence_hits.append(hit)
        else:
            overflow_hits.append(hit)
        hit_pattern_counts[xored_bytes] = seen_count + 1

    hits = (
        first_occurrence_hits + second_third_occurrence_hits + overflow_hits
    )[:_MAX_CRIB_RETURNED_MATCHES]
    return {
        "target_mode": mode_desc,
        "crib": _decode_preview(crib),
        "target_length": len(target),
        "total_printable_windows": total_printable_windows,
        "scored_candidates": scored_candidates,
        "candidates_truncated": candidates_truncated,
        "matches_truncated": candidates_truncated or len(scored_hits) > _MAX_CRIB_RETURNED_MATCHES,
        "matches": hits,
    }


def _dedupe_flags(groups: list[list[str]]) -> list[str]:
    seen: set[str] = set()
    ordered: list[str] = []
    for grp in groups:
        for tok in grp:
            if tok and tok not in seen:
                seen.add(tok)
                ordered.append(tok)
    return ordered


def run_xor_analysis(
    mode: str,
    payload: dict[str, Any],
    *,
    custom_flag_regex: str | None = None,
) -> dict[str, Any]:
    """Unified XOR workbench dispatcher."""
    m = mode.strip().lower()
    raw = parse_input_bytes(str(payload.get("input_data", "")), str(payload.get("input_format", "hex")))

    if m == "single_byte_bruteforce":
        cands = single_byte_xor_sweep(raw, top_k=12, custom_flag_regex=custom_flag_regex)
        matched = _dedupe_flags([list(c.get("matched_flags", [])) for c in cands])
        return {
            "mode": m,
            "best": cands[0] if cands else None,
            "candidates": cands,
            "output_truncated": any(bool(c.get("output_truncated")) for c in cands),
            "matched_flags": matched,
            "explanation": "Evaluates all 256 single-byte keys and scores outputs by printable ASCII ratio and English letter distribution.",
            "limitations": "Binary or non-English outputs (compressed blobs, high-entropy keys) will not score well as English text.",
        }

    if m in ("encrypt", "decrypt"):
        key = parse_input_bytes(str(payload.get("key", "")), str(payload.get("key_format", "utf8")))
        res = repeating_key_xor(raw, key)
        out_utf8 = _decode_preview(res)
        matched = (
            extract_flag_candidates(out_utf8, custom_regex=custom_flag_regex)
            if m == "decrypt"
            else []
        )
        return {
            "mode": m,
            "output_hex": res.hex(),
            "output_base64": base64.b64encode(res).decode("ascii"),
            "output_utf8": out_utf8,
            "output_length": len(out_utf8),
            "output_truncated": False,
            "matched_flags": matched,
            "key_length": len(key),
            "explanation": "Applies repeating-key XOR bytewise across the payload.",
            "limitations": "XOR is self-inverse (encrypt and decrypt perform identical operations).",
        }

    if m == "repeating_key_break":
        res = break_repeating_key_xor(raw, custom_flag_regex=custom_flag_regex)
        matched = _dedupe_flags([list(c.get("matched_flags", [])) for c in res.get("candidates", [])])
        best_trunc = bool(res.get("best") and res["best"].get("output_truncated"))
        any_trunc = any(bool(c.get("output_truncated")) for c in res.get("candidates", []))
        return {
            "mode": m,
            **res,
            "output_truncated": best_trunc or any_trunc or bool(res.get("truncated")),
            "matched_flags": matched,
            "explanation": (
                "Estimates repeating-key length using normalized Hamming distance between adjacent blocks, "
                "then solves each key-byte offset as a single-byte XOR problem."
            ),
            "limitations": "Requires sufficient ciphertext (typically >= 6× key length) and ASCII plaintext to estimate key length reliably.",
        }

    if m == "crib_drag":
        crib_bytes = str(payload.get("crib", "")).encode("utf-8")
        second_raw_str = str(payload.get("second_ciphertext", "") or "")
        second_bytes = (
            parse_input_bytes(second_raw_str, str(payload.get("input_format", "hex")))
            if second_raw_str.strip()
            else None
        )
        res = xor_crib_drag(raw, crib_bytes, second_bytes)
        match_flags: list[list[str]] = []
        for hit in res.get("matches", []):
            hit_flags = extract_flag_candidates(
                str(hit.get("recovered_text", "")),
                custom_regex=custom_flag_regex,
            )
            hit["matched_flags"] = hit_flags
            match_flags.append(hit_flags)
        return {
            "mode": m,
            **res,
            "output_truncated": bool(res.get("candidates_truncated") or res.get("matches_truncated")),
            "matched_flags": _dedupe_flags(match_flags),
            "explanation": (
                "Slides a guessed plaintext crib across C1 or C1⊕C2 to reveal printable ASCII fragments of "
                "the key or the paired plaintext."
            ),
            "limitations": "Produces false positives on short (<4-byte) cribs; use longer known prefixes such as 'flag{' or 'CTF{' when possible.",
        }

    raise ValueError(f"Unsupported XOR mode: {mode!r}")
