"""Classical ciphers and statistical cryptanalysis solvers with bounded brute-force."""

from __future__ import annotations

import math
import string
from typing import Any

from engines.crypto.frequency import (
    english_chi_squared,
    index_of_coincidence,
    score_english_text,
)

_MAX_BRUTEFORCE_INPUT_CHARS = 16_384
_SCORE_PREFIX_CHARS = 1_024
_LOWER = string.ascii_lowercase
_UPPER = string.ascii_uppercase
_ATBASH_TABLE = str.maketrans(_LOWER + _UPPER, _LOWER[::-1] + _UPPER[::-1])

_MORSE_TO_CHAR: dict[str, str] = {
    ".-": "A",
    "-...": "B",
    "-.-.": "C",
    "-..": "D",
    ".": "E",
    "..-.": "F",
    "--.": "G",
    "....": "H",
    "..": "I",
    ".---": "J",
    "-.-": "K",
    ".-..": "L",
    "--": "M",
    "-.": "N",
    "---": "O",
    ".--.": "P",
    "--.-": "Q",
    ".-.": "R",
    "...": "S",
    "-": "T",
    "..-": "U",
    "...-": "V",
    ".--": "W",
    "-..-": "X",
    "-.--": "Y",
    "--..": "Z",
    "-----": "0",
    ".----": "1",
    "..---": "2",
    "...--": "3",
    "....-": "4",
    ".....": "5",
    "-....": "6",
    "--...": "7",
    "---..": "8",
    "----.": "9",
    ".-.-.-": ".",
    "--..--": ",",
    "..--..": "?",
    "-....-": "-",
    "-..-.": "/",
    "-.-.--": "!",
    ".--.-.": "@",
    "..--.-": "_",
}
_CHAR_TO_MORSE: dict[str, str] = {v: k for k, v in _MORSE_TO_CHAR.items()}


def _parse_int_param(
    cfg: dict[str, Any],
    name: str,
    default: int,
    *,
    min_value: int | None = None,
    max_value: int | None = None,
) -> int:
    if name not in cfg:
        val = default
    else:
        raw = cfg[name]
        if isinstance(raw, bool) or raw is None:
            raise ValueError(f"Parameter '{name}' must be an integer")
        if isinstance(raw, int):
            val = raw
        elif isinstance(raw, str):
            stripped = raw.strip()
            if not stripped:
                raise ValueError(f"Parameter '{name}' must be a non-empty integer")
            try:
                val = int(stripped, 10)
            except ValueError as exc:
                raise ValueError(f"Parameter '{name}' must be an integer") from exc
        else:
            raise ValueError(f"Parameter '{name}' must be an integer")

    if min_value is not None and val < min_value:
        raise ValueError(f"Parameter '{name}' must be >= {min_value}")
    if max_value is not None and val > max_value:
        raise ValueError(f"Parameter '{name}' must be <= {max_value}")
    return val


def _parse_str_param(cfg: dict[str, Any], name: str, default: str = "") -> str:
    if name not in cfg:
        return default
    raw = cfg[name]
    if not isinstance(raw, str):
        raise ValueError(f"Parameter '{name}' must be a string")
    return raw


def _caesar_table(eff_shift: int) -> dict[int, int]:
    s = eff_shift % 26
    return str.maketrans(_LOWER + _UPPER, _LOWER[s:] + _LOWER[:s] + _UPPER[s:] + _UPPER[:s])


def _affine_table(a: int, b: int, *, decrypt: bool) -> dict[int, int]:
    if math.gcd(a, 26) != 1:
        raise ValueError(f"Affine parameter 'a' ({a}) must be coprime with 26")
    if decrypt:
        a_inv = pow(a, -1, 26)
        mapped_lower = "".join(_LOWER[(a_inv * (x - b)) % 26] for x in range(26))
        mapped_upper = mapped_lower.upper()
    else:
        mapped_lower = "".join(_LOWER[(a * x + b) % 26] for x in range(26))
        mapped_upper = mapped_lower.upper()
    return str.maketrans(_LOWER + _UPPER, mapped_lower + mapped_upper)


def caesar_transform(text: str, shift: int, decrypt: bool = True) -> str:
    """Shift ASCII letters by `shift` modulo 26."""
    eff = (-shift if decrypt else shift) % 26
    return text.translate(_caesar_table(eff))


def caesar_bruteforce(
    text: str,
    *,
    score_prefix_len: int = _SCORE_PREFIX_CHARS,
) -> list[dict[str, Any]]:
    """Try all 25 non-zero Caesar shifts on a bounded scoring prefix and transform full text."""
    if len(text) > _MAX_BRUTEFORCE_INPUT_CHARS:
        raise ValueError(
            f"Caesar brute-force input exceeds maximum of {_MAX_BRUTEFORCE_INPUT_CHARS} characters"
        )
    sample = text[:score_prefix_len]
    scored: list[tuple[float, float, int]] = []
    for shift in range(1, 26):
        cand_sample = sample.translate(_caesar_table(-shift))
        chi, pscore = score_english_text(cand_sample)
        scored.append((chi, -pscore, shift))
    scored.sort(key=lambda item: (item[0], item[1], item[2]))

    results: list[dict[str, Any]] = []
    for chi, neg_pscore, shift in scored:
        results.append(
            {
                "shift": shift,
                "output": caesar_transform(text, shift, decrypt=True),
                "chi_squared": chi,
                "printable_score": -neg_pscore,
            }
        )
    return results


def atbash_transform(text: str) -> str:
    """Apply Atbash mirror substitution (A<->Z, a<->z)."""
    return text.translate(_ATBASH_TABLE)


def affine_transform(text: str, a: int, b: int, decrypt: bool = True) -> str:
    """Encrypt or decrypt text with E(x) = (a*x + b) mod 26 where gcd(a, 26) == 1."""
    return text.translate(_affine_table(a, b, decrypt=decrypt))


def affine_bruteforce(
    text: str,
    top_k: int = 10,
    *,
    score_prefix_len: int = _SCORE_PREFIX_CHARS,
) -> list[dict[str, Any]]:
    """Sweep all 312 valid (a, b) Affine keys on a bounded prefix, then transform full text for top winners."""
    if len(text) > _MAX_BRUTEFORCE_INPUT_CHARS:
        raise ValueError(
            f"Affine brute-force input exceeds maximum of {_MAX_BRUTEFORCE_INPUT_CHARS} characters"
        )
    coprimes = [a for a in range(1, 26) if math.gcd(a, 26) == 1]
    sample = text[:score_prefix_len]
    scored: list[tuple[float, float, int, int]] = []
    for a in coprimes:
        for b in range(26):
            cand_sample = sample.translate(_affine_table(a, b, decrypt=True))
            chi, pscore = score_english_text(cand_sample)
            scored.append((chi, -pscore, a, b))
    scored.sort(key=lambda item: (item[0], item[1], item[2], item[3]))

    candidates: list[dict[str, Any]] = []
    for chi, neg_pscore, a, b in scored[:top_k]:
        candidates.append(
            {
                "a": a,
                "b": b,
                "output": affine_transform(text, a, b, decrypt=True),
                "chi_squared": chi,
                "printable_score": -neg_pscore,
            }
        )
    return candidates


def vigenere_transform(text: str, key: str, decrypt: bool = True) -> str:
    """Encrypt or decrypt using Vigenère polyalphabetic substitution."""
    shifts = [ord(ch.upper()) - ord("A") for ch in key if "a" <= ch <= "z" or "A" <= ch <= "Z"]
    if not shifts:
        raise ValueError("Vigenère key must contain at least one ASCII letter A–Z")
    out: list[str] = []
    k_idx = 0
    for ch in text:
        if "a" <= ch <= "z":
            sh = shifts[k_idx % len(shifts)]
            eff = -sh if decrypt else sh
            out.append(chr(ord("a") + (ord(ch) - ord("a") + eff) % 26))
            k_idx += 1
        elif "A" <= ch <= "Z":
            sh = shifts[k_idx % len(shifts)]
            eff = -sh if decrypt else sh
            out.append(chr(ord("A") + (ord(ch) - ord("A") + eff) % 26))
            k_idx += 1
        else:
            out.append(ch)
    return "".join(out)


def vigenere_break(
    text: str,
    key_len: int | None = None,
    *,
    score_prefix_len: int = _SCORE_PREFIX_CHARS,
) -> dict[str, Any]:
    """Recover Vigenère key and plaintext via column IoC + chi-squared frequency analysis."""
    if len(text) > _MAX_BRUTEFORCE_INPUT_CHARS:
        raise ValueError(
            f"Vigenère break input exceeds maximum of {_MAX_BRUTEFORCE_INPUT_CHARS} characters"
        )
    letters = [ch.upper() for ch in text[: min(len(text), 4096)] if "a" <= ch <= "z" or "A" <= ch <= "Z"]
    if len(letters) < 12:
        raise ValueError("Vigenère statistical key recovery requires at least 12 alphabetic characters")

    if key_len is not None:
        if key_len < 1 or key_len > 32:
            raise ValueError("key_len must be between 1 and 32")
        candidate_lengths = [key_len]
    else:
        max_k = min(16, max(2, len(letters) // 4))
        scored_lengths: list[tuple[int, float]] = []
        for k in range(2, max_k + 1):
            col_iocs = [
                index_of_coincidence("".join(letters[i::k]))
                for i in range(k)
                if len(letters[i::k]) >= 2
            ]
            avg_ioc = sum(col_iocs) / max(len(col_iocs), 1)
            scored_lengths.append((k, avg_ioc))
        scored_lengths.sort(key=lambda pair: pair[1], reverse=True)
        candidate_lengths = [k for k, _ in scored_lengths[:4]] or [2]

    candidates: list[dict[str, Any]] = []
    for k in candidate_lengths:
        key_chars: list[str] = []
        for offset in range(k):
            col = "".join(letters[offset::k])[:score_prefix_len]
            best_shift = 0
            best_chi = float("inf")
            for shift in range(26):
                shifted = caesar_transform(col, shift, decrypt=True)
                chi = english_chi_squared(shifted)
                if chi < best_chi:
                    best_chi = chi
                    best_shift = shift
            key_chars.append(chr(ord("A") + best_shift))
        recovered_key = "".join(key_chars)
        plaintext = vigenere_transform(text, recovered_key, decrypt=True)
        chi, pscore = score_english_text(plaintext[:score_prefix_len])
        candidates.append(
            {
                "key": recovered_key,
                "key_length": k,
                "output": plaintext,
                "chi_squared": chi,
                "printable_score": pscore,
            }
        )

    candidates.sort(key=lambda c: (c["chi_squared"], -c["printable_score"]))
    return {"best": candidates[0], "candidates": candidates}


def rail_fence_transform(text: str, rails: int, decrypt: bool = True) -> str:
    """Encrypt or decrypt Rail Fence transposition cipher."""
    if rails < 2 or rails > 32:
        raise ValueError("Rails must be between 2 and 32")
    n = len(text)
    if n <= 1 or rails >= n:
        return text

    pattern: list[int] = []
    rail = 0
    direction = 1
    for _ in range(n):
        pattern.append(rail)
        if rail == 0:
            direction = 1
        elif rail == rails - 1:
            direction = -1
        rail += direction

    if not decrypt:
        bins: list[list[str]] = [[] for _ in range(rails)]
        for ch, r in zip(text, pattern):
            bins[r].append(ch)
        return "".join("".join(b) for b in bins)

    counts = [pattern.count(r) for r in range(rails)]
    rail_slices: list[list[str]] = []
    pos = 0
    for c in counts:
        rail_slices.append(list(text[pos : pos + c]))
        pos += c

    rail_ptrs = [0] * rails
    out: list[str] = []
    for r in pattern:
        out.append(rail_slices[r][rail_ptrs[r]])
        rail_ptrs[r] += 1
    return "".join(out)


def rail_fence_bruteforce(
    text: str,
    max_rails: int = 12,
    *,
    score_prefix_len: int = _SCORE_PREFIX_CHARS,
) -> list[dict[str, Any]]:
    """Sweep Rail Fence key sizes 2..max_rails and rank by English chi-squared."""
    if len(text) > _MAX_BRUTEFORCE_INPUT_CHARS:
        raise ValueError(
            f"Rail Fence brute-force input exceeds maximum of {_MAX_BRUTEFORCE_INPUT_CHARS} characters"
        )
    if max_rails < 2 or max_rails > 32:
        raise ValueError("max_rails must be between 2 and 32")
    upper = min(max_rails, max(2, len(text)))
    results: list[dict[str, Any]] = []
    for r in range(2, upper + 1):
        cand = rail_fence_transform(text, r, decrypt=True)
        chi, pscore = score_english_text(cand[:score_prefix_len])
        results.append(
            {
                "rails": r,
                "output": cand,
                "chi_squared": chi,
                "printable_score": pscore,
            }
        )
    results.sort(key=lambda item: (item["chi_squared"], -item["printable_score"], item["rails"]))
    return results


def substitution_transform(text: str, key_alphabet: str, decrypt: bool = True) -> str:
    """Apply a 26-letter monoalphabetic substitution mapping."""
    cleaned = "".join(ch.upper() for ch in key_alphabet if "a" <= ch <= "z" or "A" <= ch <= "Z")
    if len(cleaned) != 26 or len(set(cleaned)) != 26:
        raise ValueError("Substitution key_alphabet must contain all 26 unique ASCII letters A–Z")
    table = (
        str.maketrans(cleaned + cleaned.lower(), _UPPER + _LOWER)
        if decrypt
        else str.maketrans(_UPPER + _LOWER, cleaned + cleaned.lower())
    )
    return text.translate(table)


def morse_transform(text: str, decrypt: bool = True) -> str:
    """Encode or decode International Morse code (using `/` for word separation)."""
    if decrypt:
        words = text.strip().replace("   ", " / ").split("/")
        decoded_words: list[str] = []
        for word in words:
            tokens = [t for t in word.strip().split() if t]
            chars = []
            for tok in tokens:
                ch = _MORSE_TO_CHAR.get(tok)
                if ch is None:
                    raise ValueError(f"Unknown Morse symbol: {tok!r}")
                chars.append(ch)
            decoded_words.append("".join(chars))
        return " ".join(decoded_words)

    encoded_words: list[str] = []
    for word in text.split(" "):
        tokens = [_CHAR_TO_MORSE.get(ch.upper(), "") for ch in word]
        encoded_words.append(" ".join(t for t in tokens if t))
    return " / ".join(w for w in encoded_words if w)


def baconian_transform(text: str, decrypt: bool = True) -> str:
    """Encode or decode 26-letter 5-bit Baconian cipher (A/B notation)."""
    if decrypt:
        cleaned = "".join(ch.upper() for ch in text if ch.upper() in ("A", "B"))
        if not cleaned or len(cleaned) % 5 != 0:
            raise ValueError("Baconian ciphertext must consist of groups of 5 A/B characters")
        out: list[str] = []
        for i in range(0, len(cleaned), 5):
            chunk = cleaned[i : i + 5]
            val = int(chunk.replace("A", "0").replace("B", "1"), 2)
            if val >= 26:
                raise ValueError(f"Baconian chunk {chunk!r} out of A–Z range")
            out.append(chr(ord("A") + val))
        return "".join(out)

    out_chunks: list[str] = []
    for ch in text.upper():
        if "A" <= ch <= "Z":
            idx = ord(ch) - ord("A")
            bits = f"{idx:05b}".replace("0", "A").replace("1", "B")
            out_chunks.append(bits)
    return " ".join(out_chunks)


_ALLOWED_CLASSICAL_MODES: dict[str, frozenset[str]] = {
    "caesar": frozenset({"encrypt", "decrypt", "bruteforce"}),
    "atbash": frozenset({"transform", "encrypt", "decrypt"}),
    "affine": frozenset({"encrypt", "decrypt", "bruteforce"}),
    "vigenere": frozenset({"encrypt", "decrypt", "break"}),
    "rail_fence": frozenset({"encrypt", "decrypt", "bruteforce"}),
    "substitution": frozenset({"encrypt", "decrypt"}),
    "morse": frozenset({"encrypt", "decrypt"}),
    "baconian": frozenset({"encrypt", "decrypt"}),
}


def run_classical_cipher(
    cipher: str,
    mode: str,
    text: str,
    params: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Unified classical cipher dispatcher returning output, candidates, and explanation."""
    cfg = params if params is not None else {}
    if not isinstance(cfg, dict):
        raise ValueError("params must be an object")
    c_norm = cipher.strip().lower()
    m_norm = mode.strip().lower()

    allowed_modes = _ALLOWED_CLASSICAL_MODES.get(c_norm)
    if allowed_modes is None:
        raise ValueError(f"Unsupported classical cipher: {cipher!r}")
    if m_norm not in allowed_modes:
        allowed_list = ", ".join(sorted(allowed_modes))
        raise ValueError(
            f"Unsupported mode {mode!r} for classical cipher {c_norm!r}. Allowed modes: {allowed_list}"
        )

    if c_norm == "caesar":
        if m_norm == "bruteforce":
            cands = caesar_bruteforce(text)
            return {
                "cipher": "caesar",
                "mode": "bruteforce",
                "output": cands[0]["output"] if cands else "",
                "candidates": cands,
                "explanation": (
                    f"Sweeps all 25 shifts modulo 26 (scored on prefix up to {_SCORE_PREFIX_CHARS} chars, "
                    "returning full transformed candidates)."
                ),
                "limitations": (
                    f"Capped at {_MAX_BRUTEFORCE_INPUT_CHARS} chars. Very short strings (<20 letters) or "
                    "non-English flags may not rank shift #1 highest."
                ),
            }
        shift = _parse_int_param(cfg, "shift", 3, min_value=-1_000_000, max_value=1_000_000)
        out = caesar_transform(text, shift, decrypt=(m_norm == "decrypt"))
        return {
            "cipher": "caesar",
            "mode": m_norm,
            "output": out,
            "candidates": [],
            "explanation": f"Applied Caesar shift {shift} ({m_norm}) preserving punctuation and letter case.",
            "limitations": "Modifies only ASCII A–Z / a–z characters.",
        }

    if c_norm == "atbash":
        return {
            "cipher": "atbash",
            "mode": "transform",
            "output": atbash_transform(text),
            "candidates": [],
            "explanation": "Applies involution A↔Z, B↔Y, ..., M↔N across ASCII letters.",
            "limitations": "Atbash is self-inverse and affects only A–Z / a–z.",
        }

    if c_norm == "affine":
        if m_norm == "bruteforce":
            cands = affine_bruteforce(text)
            return {
                "cipher": "affine",
                "mode": "bruteforce",
                "output": cands[0]["output"] if cands else "",
                "candidates": cands,
                "explanation": (
                    f"Evaluates all 312 valid (a, b) keys where gcd(a, 26) == 1 using a {_SCORE_PREFIX_CHARS}-char "
                    "scoring prefix, then transforms full text for top winners."
                ),
                "limitations": (
                    f"Capped at {_MAX_BRUTEFORCE_INPUT_CHARS} chars; verify top candidates manually if the "
                    "leading prefix contains non-English tokens."
                ),
            }
        a = _parse_int_param(cfg, "a", 5, min_value=-1_000_000, max_value=1_000_000)
        b = _parse_int_param(cfg, "b", 8, min_value=-1_000_000, max_value=1_000_000)
        out = affine_transform(text, a, b, decrypt=(m_norm == "decrypt"))
        return {
            "cipher": "affine",
            "mode": m_norm,
            "output": out,
            "candidates": [],
            "explanation": f"Applied Affine mapping E(x)=({a}x+{b}) mod 26.",
            "limitations": "Requires gcd(a, 26) == 1 so modular inverse exists.",
        }

    if c_norm == "vigenere":
        if m_norm == "break":
            raw_klen = cfg.get("key_length")
            klen: int | None
            if raw_klen in (None, "", 0):
                klen = None
            else:
                klen = _parse_int_param(cfg, "key_length", 0, min_value=1, max_value=32)
            res = vigenere_break(text, key_len=klen)
            return {
                "cipher": "vigenere",
                "mode": "break",
                "output": res["best"]["output"],
                "recovered_key": res["best"]["key"],
                "candidates": res["candidates"],
                "explanation": "Estimates key length using per-column Index of Coincidence and solves each column via Caesar chi-squared minimization.",
                "limitations": f"Capped at {_MAX_BRUTEFORCE_INPUT_CHARS} chars; requires natural English text (>= 4× key length).",
            }
        key = _parse_str_param(cfg, "key", "")
        out = vigenere_transform(text, key, decrypt=(m_norm == "decrypt"))
        return {
            "cipher": "vigenere",
            "mode": m_norm,
            "output": out,
            "candidates": [],
            "explanation": "Polyalphabetic Vigenère cipher shifting alphabetic characters sequentially by the key.",
            "limitations": "Non-alphabetic characters are left untouched and do not advance the key index.",
        }

    if c_norm == "rail_fence":
        if m_norm == "bruteforce":
            max_rails = _parse_int_param(cfg, "max_rails", 12, min_value=2, max_value=32)
            cands = rail_fence_bruteforce(text, max_rails=max_rails)
            return {
                "cipher": "rail_fence",
                "mode": "bruteforce",
                "output": cands[0]["output"] if cands else "",
                "candidates": cands,
                "explanation": "Tests zigzag Rail Fence transpositions across 2..max_rails.",
                "limitations": f"Capped at {_MAX_BRUTEFORCE_INPUT_CHARS} chars and assumes zero initial rail offset.",
            }
        rails = _parse_int_param(cfg, "rails", 3, min_value=2, max_value=32)
        out = rail_fence_transform(text, rails, decrypt=(m_norm == "decrypt"))
        return {
            "cipher": "rail_fence",
            "mode": m_norm,
            "output": out,
            "candidates": [],
            "explanation": f"Applied {rails}-rail zigzag transposition ({m_norm}).",
            "limitations": "Standard zero-offset Rail Fence model.",
        }

    if c_norm == "substitution":
        key_alpha = _parse_str_param(cfg, "key_alphabet", "")
        out = substitution_transform(text, key_alpha, decrypt=(m_norm == "decrypt"))
        return {
            "cipher": "substitution",
            "mode": m_norm,
            "output": out,
            "candidates": [],
            "explanation": "Monoalphabetic substitution mapped via an explicit 26-letter key alphabet.",
            "limitations": "Preserves spacing and punctuation if present in the ciphertext.",
        }

    if c_norm == "morse":
        out = morse_transform(text, decrypt=(m_norm == "decrypt"))
        return {
            "cipher": "morse",
            "mode": m_norm,
            "output": out,
            "candidates": [],
            "explanation": "International Morse decoder/encoder (space-separated letters, `/` for words).",
            "limitations": "Requires recognizable letter delimiters; concatenated Morse without spaces is ambiguous.",
        }

    if c_norm == "baconian":
        out = baconian_transform(text, decrypt=(m_norm == "decrypt"))
        return {
            "cipher": "baconian",
            "mode": m_norm,
            "output": out,
            "candidates": [],
            "explanation": "5-bit binary A/B Baconian cipher over 26 letters.",
            "limitations": "Uses 26-letter alphabet (A=00000..Z=11001); 24-letter I/J=U/V variants differ slightly on letters I–Z.",
        }

    raise ValueError(f"Unsupported classical cipher: {cipher!r}")
