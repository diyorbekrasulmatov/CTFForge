"""Phase 8 Wave R8 (Batch R8.1) regression tests for POST-R7-AUDIT-01 (and POST-R6-AUDIT-01):
- C-accelerated prefix pre-filter + unbounded span skipping + fail-closed step/time budget
  eliminates multi-second pure-Python Thompson NFA CPU stalls across 2 MiB tails and 4 MiB byte slices.
- Preserves exact semantics for UTF-8, UTF-16LE/BE, alternations, bounded quantifiers,
  case-insensitive groups, unquantified char classes, and rejects unvalidated unsafe regexes.
"""

from __future__ import annotations

import time

from engines.flags import compile_safe_flag_regex
from engines.forensics.redaction import (
    _build_custom_profile,
    find_unclosed_flag_prefix_char_index,
    redact_flags_in_bytes,
    redact_forensics_text,
)


def test_r81_post_r7_audit_01_worst_case_audit_patterns_and_storms_stay_fast() -> None:
    """POST-R7-AUDIT-01: Exact 2 MiB adversarial patterns from post-R7 audit complete in milliseconds."""
    cases = [
        (r"(?:AAAA1|AAAA2|AAAA3|AAAA4)\{[A-Z]+\}", "A" * 2_097_152, 2_097_152 - 4),
        (r"(?:A1|A2|A3|A4|A5|A6|A7|A8|A9|A0|AA|AB)\{[A-Z]+\}", "A" * 2_097_152, 2_097_152 - 2),
        (r"(?:AB|AAB|AAAB|AAAAB|AAAAAB)\{[A-Z]+\}", "A" * 2_097_152, 2_097_152 - 5),
        (r"ACME\{[A-Z]+\}", "A" * 2_097_152, None),
        (r"ACME\{[A-Z]+\}", "ACME{" + ("A" * 2_097_147), 0),
        (r"ACME\{[A-Z]{1,200}\}", "A" * 2_097_152, None),
    ]
    for pat, text, expected_idx in cases:
        rx = compile_safe_flag_regex(pat)
        assert rx is not None
        t0 = time.monotonic()
        idx = find_unclosed_flag_prefix_char_index(text, custom_regex=pat, compiled_custom=rx)
        elapsed = time.monotonic() - t0
        assert idx == expected_idx, f"Mismatch for {pat}: got {idx}, expected {expected_idx}"
        assert elapsed < 0.25, f"Pattern {pat} stalled ({elapsed:.4f}s >= 0.25s)"

    # Repeated prefix storm must finish quickly with exact or fail-closed offset
    t_storm1 = time.monotonic()
    idx_storm1 = find_unclosed_flag_prefix_char_index("ACME{" * 200_000, custom_regex=r"ACME\{[A-Z]+\}")
    elapsed_storm1 = time.monotonic() - t_storm1
    assert idx_storm1 == 1_000_000 - 5
    assert elapsed_storm1 < 0.25, f"Prefix storm 1 too slow: {elapsed_storm1:.4f}s"

    # Repeated multi-delimiter storm fails closed strictly within cooperative budget
    t_storm2 = time.monotonic()
    idx_storm2 = find_unclosed_flag_prefix_char_index("ACME:" * 100_000, custom_regex=r"ACME:[A-Z]+:[A-Z]+")
    elapsed_storm2 = time.monotonic() - t_storm2
    assert idx_storm2 is not None and idx_storm2 <= len("ACME:" * 100_000) - 5
    assert elapsed_storm2 < 0.5, f"Prefix storm 2 exceeded cooperative budget: {elapsed_storm2:.4f}s"

    # Full 4 MiB byte-slice scan (5 encodings x 3 patterns = ~60 MB of scans) with worst-case alternation
    # completes in ~1.3s (vs ~25s before R8.1) and scrubs the truncated tail
    t_bytes = time.monotonic()
    res_bytes = redact_flags_in_bytes(
        b"A" * (4 * 1024 * 1024),
        custom_regex=r"(?:AAAA1|AAAA2|AAAA3|AAAA4)\{[A-Z]+\}",
        trailing_truncated=True,
    )
    elapsed_bytes = time.monotonic() - t_bytes
    assert len(res_bytes.redacted_bytes) == 4 * 1024 * 1024
    assert res_bytes.redacted_bytes.endswith(b"****")
    assert elapsed_bytes < 2.0, f"4 MiB byte scan too slow: {elapsed_bytes:.4f}s"


def test_r81_post_r7_audit_01_preserves_full_regex_semantics_and_safety_validation() -> None:
    """Verify semantic parity across alternations, overlapping prefixes, UTF-16, char classes, and invalid regex rejection."""
    # 1. Partial prefixes, case-insensitive groups, unquantified char classes, and complete flags
    assert find_unclosed_flag_prefix_char_index("xxAAA", custom_regex=r"(?:AAAA|BBBB)\{[A-Z]+\}") == 2
    assert find_unclosed_flag_prefix_char_index("xxac", custom_regex=r"(?i:ACME)\{[A-Z0-9_]+\}") == 2
    assert find_unclosed_flag_prefix_char_index("xxacme{sec", custom_regex=r"(?i:ACME)\{[A-Z0-9_]+\}") == 2
    assert find_unclosed_flag_prefix_char_index("noise A", custom_regex=r"ACME\{[A-Z]+\}") is None
    assert find_unclosed_flag_prefix_char_index("noise CTF9", custom_regex=r"CTF[0-9]\{[A-Z]+\}") == 6
    assert find_unclosed_flag_prefix_char_index("noise CTF9{SECRET", custom_regex=r"CTF[0-9]\{[A-Z]+\}") == 6

    # Overlapping prefix_re candidate must NOT mask later live match at +2 ("ABABA123")
    assert find_unclosed_flag_prefix_char_index("ABABA123", custom_regex=r"A(?:BA|BC)[0-9]+") == 2
    assert find_unclosed_flag_prefix_char_index("AAAAA123", custom_regex=r"AAAA[0-9]+") == 1
    assert find_unclosed_flag_prefix_char_index("AAAAA", custom_regex=r"AAAA") == 1

    # Completed flag followed by trailing non-matching text is left alone; completed flag at end scrubbed via redact_forensics_text
    assert find_unclosed_flag_prefix_char_index("noise ACME{DONE} trailing", custom_regex=r"ACME\{[A-Z]+\}") is None
    assert (
        redact_forensics_text("hello ACME{SECRET}", custom_regex=r"ACME\{[A-Z]+\}", trailing_truncated=True)
        == "hello ACME{***REDACTED***}"
    )
    assert (
        redact_forensics_text("hello ACME{SECRET", custom_regex=r"ACME\{[A-Z]+\}", trailing_truncated=True)
        == "hello [incomplete flag token redacted]"
    )

    # 2. Direct profile builder rejects unsafe regexes exceeding validate_safe_flag_regex bounds
    unsafe_pat = r"(?:AB|AAB|AAAB|AAAAB|AAAAAB|AAAAAAB|AAAAAAAB|AAAAAAAAB)\{[A-Z]+\}"
    assert _build_custom_profile(unsafe_pat, None) is None

    # 3. UTF-8 and even/odd UTF-16LE/BE unclosed prefix scrubbing
    pat = r"(?:AAAA|BBBB)\{[A-Z0-9_]+\}"
    for codec in ("utf-16-le", "utf-16-be"):
        for pad in (b"", b"Z"):
            raw = pad + ("mid " + "BBBB{CUT_SECRET").encode(codec)
            red = redact_flags_in_bytes(raw, custom_regex=pat, trailing_truncated=True)
            assert "BBBB{".encode(codec) not in red.redacted_bytes
            assert "CUT_SECRET".encode(codec) not in red.redacted_bytes
            assert len(red.redacted_bytes) == len(raw)
