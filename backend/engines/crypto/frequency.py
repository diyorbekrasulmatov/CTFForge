"""Statistical frequency, entropy, and Index of Coincidence analysis."""

from __future__ import annotations

import math
import string
from collections import Counter
from typing import Any

# Standard English monographic letter frequencies (%)
ENGLISH_FREQ_PCT: dict[str, float] = {
    "A": 8.167,
    "B": 1.492,
    "C": 2.782,
    "D": 4.253,
    "E": 12.702,
    "F": 2.228,
    "G": 2.015,
    "H": 6.094,
    "I": 6.966,
    "J": 0.153,
    "K": 0.772,
    "L": 4.025,
    "M": 2.406,
    "N": 6.749,
    "O": 7.507,
    "P": 1.929,
    "Q": 0.095,
    "R": 5.987,
    "S": 6.327,
    "T": 9.056,
    "U": 2.758,
    "V": 0.978,
    "W": 2.360,
    "X": 0.150,
    "Y": 1.974,
    "Z": 0.074,
}

_ALLOWED_TEXT_PUNCT = frozenset(" \t\r\n.,;:!?-_/{}()[]'\"+=")


def shannon_entropy(data: bytes | str) -> float:
    """Compute Shannon entropy in bits per byte/symbol (0.0 to 8.0)."""
    if not data:
        return 0.0
    raw = data.encode("utf-8", errors="replace") if isinstance(data, str) else data
    total = len(raw)
    if total == 0:
        return 0.0
    counts = Counter(raw)
    ent = 0.0
    for count in counts.values():
        p = count / total
        ent -= p * math.log2(p)
    return round(ent, 4)


def index_of_coincidence(text: str) -> float:
    """Compute normalized Index of Coincidence over ASCII letters A-Z."""
    letters = [ch.upper() for ch in text if "a" <= ch <= "z" or "A" <= ch <= "Z"]
    n = len(letters)
    if n < 2:
        return 0.0
    counts = Counter(letters)
    num = sum(c * (c - 1) for c in counts.values())
    return round(num / (n * (n - 1)), 6)


def score_english_text(text: str) -> tuple[float, float]:
    """Compute (chi_squared, printable_score) in a single pass over text."""
    if not text:
        return 1_000_000.0, 0.0

    total_len = len(text)
    counts: Counter[str] = Counter()
    alpha_count = 0
    alpha_or_wrap = 0
    printable = 0
    non_ascii_or_ctrl = 0
    unusual_punct = 0

    for ch in text:
        code = ord(ch)
        if 32 <= code <= 126 or code in (9, 10, 13):
            printable += 1
        else:
            non_ascii_or_ctrl += 1

        if 97 <= code <= 122:
            alpha_count += 1
            alpha_or_wrap += 1
            counts[chr(code - 32)] += 1
        elif 65 <= code <= 90:
            alpha_count += 1
            alpha_or_wrap += 1
            counts[ch] += 1
        elif ch in (" ", "_", "-", "{", "}"):
            alpha_or_wrap += 1
        elif not (48 <= code <= 57 or ch in _ALLOWED_TEXT_PUNCT):
            if 32 <= code <= 126:
                unusual_punct += 1

    non_printable = total_len - printable
    if alpha_count == 0:
        chi = round(10_000.0 + non_printable * 500.0, 3)
        printable_ratio = printable / total_len
        pscore = round(printable_ratio * 25.0, 2) if printable_ratio < 0.7 else round(
            min(100.0, (printable_ratio * 30.0) + ((alpha_or_wrap / total_len) * 20.0)), 2
        )
        return chi, pscore

    chi = 0.0
    for letter, pct in ENGLISH_FREQ_PCT.items():
        expected = alpha_count * (pct / 100.0)
        observed = counts.get(letter, 0)
        diff = observed - expected
        chi += (diff * diff) / max(expected, 1e-6)

    chi += non_ascii_or_ctrl * 250.0 + unusual_punct * 25.0
    if alpha_count / total_len < 0.35:
        chi += 150.0
    chi_rounded = round(chi, 3)

    printable_ratio = printable / total_len
    if printable_ratio < 0.7:
        return chi_rounded, round(printable_ratio * 25.0, 2)

    alpha_ratio = alpha_or_wrap / total_len
    chi_component = max(0.0, 50.0 * math.exp(-chi_rounded / max(80.0, total_len * 1.5)))
    score = (printable_ratio * 30.0) + (alpha_ratio * 20.0) + chi_component
    return chi_rounded, round(min(100.0, max(0.0, score)), 2)


def english_chi_squared(text: str) -> float:
    """Compute English chi-squared statistic with non-printable and symbol penalties."""
    chi, _ = score_english_text(text)
    return chi


def printable_english_score(text: str, *, chi_squared: float | None = None) -> float:
    """Compute heuristic plaintext score from 0.0 to 100.0 (higher is more plaintext-like)."""
    if chi_squared is None:
        _, pscore = score_english_text(text)
        return pscore
    if not text:
        return 0.0
    total = len(text)
    printable = sum(1 for ch in text if 32 <= ord(ch) <= 126 or ch in ("\n", "\r", "\t"))
    printable_ratio = printable / total
    if printable_ratio < 0.7:
        return round(printable_ratio * 25.0, 2)
    alpha_space = sum(
        1 for ch in text if ("a" <= ch <= "z" or "A" <= ch <= "Z" or ch in (" ", "_", "-", "{", "}"))
    )
    alpha_ratio = alpha_space / total
    chi_component = max(0.0, 50.0 * math.exp(-chi_squared / max(80.0, total * 1.5)))
    score = (printable_ratio * 30.0) + (alpha_ratio * 20.0) + chi_component
    return round(min(100.0, max(0.0, score)), 2)


def _interpret_ioc(ioc: float, alpha_count: int) -> str:
    if alpha_count < 16:
        return "Sample too short (<16 letters) for reliable Index of Coincidence classification."
    if ioc >= 0.058:
        return "High IoC (~0.060–0.075): consistent with English plaintext, monoalphabetic substitution, or transposition."
    if ioc >= 0.045:
        return "Moderate IoC (~0.045–0.057): suggests short-key polyalphabetic cipher (e.g., Vigenère) or mixed-format text."
    return "Low IoC (<0.045): near uniform distribution (~0.0385); consistent with long polyalphabetic key, XOR stream, or modern cipher/encoding."


def _estimate_key_lengths(letters: str, min_len: int = 2, max_len: int = 16) -> list[dict[str, Any]]:
    if len(letters) < 12:
        return []
    candidates: list[dict[str, Any]] = []
    upper_bound = min(max_len, max(2, len(letters) // 3))
    for k in range(min_len, upper_bound + 1):
        col_iocs = []
        for offset in range(k):
            col = letters[offset::k]
            if len(col) >= 2:
                col_iocs.append(index_of_coincidence(col))
        if col_iocs:
            avg_ioc = sum(col_iocs) / len(col_iocs)
            candidates.append({"key_length": k, "avg_column_ioc": round(avg_ioc, 5)})

    candidates.sort(key=lambda item: item["avg_column_ioc"], reverse=True)
    return candidates[:8]


def analyze_frequency(text: str) -> dict[str, Any]:
    """Run statistical frequency, entropy, IoC, and n-gram analysis on text."""
    letters_only = "".join(ch.upper() for ch in text if "a" <= ch <= "z" or "A" <= ch <= "Z")
    alpha_count = len(letters_only)
    counts = Counter(letters_only)

    letter_frequencies = []
    for letter in string.ascii_uppercase:
        cnt = counts.get(letter, 0)
        obs_pct = round((cnt / alpha_count) * 100.0, 2) if alpha_count > 0 else 0.0
        letter_frequencies.append(
            {
                "letter": letter,
                "count": cnt,
                "observed_pct": obs_pct,
                "expected_english_pct": ENGLISH_FREQ_PCT[letter],
            }
        )

    bigram_counts = Counter(
        letters_only[i : i + 2] for i in range(max(0, len(letters_only) - 1))
    )
    trigram_counts = Counter(
        letters_only[i : i + 3] for i in range(max(0, len(letters_only) - 2))
    )

    ioc = index_of_coincidence(text)
    ent = shannon_entropy(text)
    chi, pscore = score_english_text(text)

    return {
        "length_chars": len(text),
        "alpha_count": alpha_count,
        "shannon_entropy": ent,
        "index_of_coincidence": ioc,
        "ioc_interpretation": _interpret_ioc(ioc, alpha_count),
        "chi_squared_english": chi,
        "printable_score": pscore,
        "letter_frequencies": letter_frequencies,
        "top_bigrams": [{"ngram": bg, "count": c} for bg, c in bigram_counts.most_common(10)],
        "top_trigrams": [{"ngram": tg, "count": c} for tg, c in trigram_counts.most_common(10)],
        "estimated_key_lengths": _estimate_key_lengths(letters_only),
        "explanation": (
            "Measures byte-level Shannon entropy (0–8 bits/byte), Index of Coincidence over A–Z "
            "(English ≈ 0.0667 vs uniform random ≈ 0.0385), and monoalphabetic chi-squared fit."
        ),
        "limitations": (
            "IoC and English chi-squared require at least ~30 alphabetic characters for reliable discrimination; "
            "non-English plaintexts or flags containing random hex tokens yield higher chi-squared values."
        ),
    }
