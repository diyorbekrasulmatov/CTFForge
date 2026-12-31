"""Phase 8 Wave R9 (Batch R9.1) regression tests for POST-R8-AUDIT-01..04 (POST-R7-AUDIT-01 / POST-R6-AUDIT-01):
- POST-R8-AUDIT-01: Multi-character non-letter alternation prefix anchors never clip branches or cause false negatives.
- POST-R8-AUDIT-02: >2 MiB / >3 MiB flag spans fail closed (zero plaintext flag leakage in bytes, text, carve, previews).
- POST-R8-AUDIT-03: UTF-16LE/BE left_capped 2-byte boundary lookbehind detects 0x00 high bytes cleanly.
- POST-R8-AUDIT-04: C-speed stop-delimiter run extension eliminates double-NUL & pure-Python file-probe slow loops.
"""

from __future__ import annotations

import io
import random
import struct
import time
from pathlib import Path
from typing import Any

from engines.flags import _parse_and_flatten_regex, compile_safe_flag_regex
from engines.forensics import redaction
from engines.forensics.audio_stego import _parse_riff_wave
from engines.forensics.pcap import _parse_dns_payload, _parse_http_payload
from engines.forensics.redaction import (
    _build_custom_profile_cached,
    _byte_in_unbounded_run,
    _extend_unbounded_run_right,
    _file_extend_unbounded_left,
    _file_extend_unbounded_right,
    find_unclosed_flag_prefix_char_index,
    read_redacted_blob_slice,
    redact_flags_in_bytes,
    redact_forensics_text,
)
from engines.forensics.triage import search_forensics_strings


def _reference_unclosed_prefix_start(text: str, raw_pat: str) -> int | None:
    """Naive reference Thompson NFA across all suffix start offsets (ground-truth oracle for small inputs)."""
    atoms = tuple(_parse_and_flatten_regex(raw_pat))
    low_branches = tuple(tuple(b.lower() for b in a.alt_branches) for a in atoms)
    n = len(text)
    min_prefix = min(2, len(atoms))
    for start in range(0, max(0, n - min_prefix + 1)):
        if text[start] not in atoms[0].first_chars:
            continue
        active: dict[tuple[int, int, int, int], int] = {(0, 0, -1, 0): start}
        for pos in range(start, n):
            redaction._nfa_epsilon_close_map(active, atoms)
            active = redaction._nfa_step_char(active, text[pos], atoms, low_branches)
            if not active:
                break
        if active:
            return start
    return None


def test_r91_post_r8_audit_01_multi_char_non_letter_alternation_and_fuzz() -> None:
    """POST-R8-AUDIT-01: Exact multi-char non-letter alternation patterns and random fuzz produce zero false negatives."""
    exact_cases = [
        (r"(?:_foo|_bar)[0-9]+", "_bar12345", 0),
        (r"(?:123|145)[a-z]+", "145abcde", 0),
        (r"F(?:_ab|_cdef)X[0-9]+", "F_cdefX123", 0),
        (r"(?:_a|_bcdef)[0-9]+", "junk_bcdef99", 4),
        (r"(?:_foo|_bar)\{[A-Z]+\}", "xx_bar{SECRET", 2),
        (r"(?:99a|99bbb)_[0-9]+", "zzz99bbb_12", 3),
        (r"(?:CTFX|CTFY)[0-9]+", "abCTFY999", 2),
    ]
    for pat, sample, expected in exact_cases:
        compiled = compile_safe_flag_regex(pat)
        assert compiled is not None
        got = find_unclosed_flag_prefix_char_index(sample, custom_regex=pat, compiled_custom=compiled)
        assert got == expected, f"Pattern {pat!r} on {sample!r}: got={got}, expected={expected}"
        bytes_res = redact_flags_in_bytes(
            sample.encode("ascii"), custom_regex=pat, compiled_custom=compiled, trailing_truncated=True
        )
        assert bytes_res.redacted_spans_count >= 1
        assert sample[expected:].encode("ascii") not in bytes_res.redacted_bytes

    # Property-based differential fuzz against reference Thompson NFA (with non-letter, numeric, and alpha alternations)
    fuzz_patterns = [
        r"(?:_foo|_bar)[0-9]+",
        r"(?:123|145)[a-z]+",
        r"F(?:_ab|_cdef)X[0-9]+",
        r"(?:_a|_bcdef)[0-9]+",
        r"(?:AB|CD)\{[A-Z0-9_]+\}",
        r"(?i:flag)(?:_v1|_v22):[a-z0-9]+",
    ]
    rng = random.Random(20261213)
    alphabet = "_foo_bar12345abcdeFXzCTFY{}:"
    for pat in fuzz_patterns:
        compiled = compile_safe_flag_regex(pat)
        assert compiled is not None
        for _ in range(150):
            ln = rng.randint(2, 30)
            s = "".join(rng.choice(alphabet) for _ in range(ln))
            oracle = _reference_unclosed_prefix_start(s, pat)
            got = find_unclosed_flag_prefix_char_index(s, custom_regex=pat, compiled_custom=compiled)
            assert got == oracle, f"Fuzz mismatch pat={pat!r} s={s!r}: got={got}, oracle={oracle}"


def test_r91_post_r8_audit_02_over_3mib_flags_never_fail_open() -> None:
    """POST-R8-AUDIT-02: >2 MiB / >3 MiB flag spans in bytes and text scrub completely without failing open."""
    pat = r"ACME\{[A-Z]+\}"
    compiled = compile_safe_flag_regex(pat)
    assert compiled is not None

    # This test checks what is masked, not how fast, so a busy computer must not end a scan early.
    def enough_time() -> float:
        return time.monotonic() + 10.0

    # 1. Exact post-R8 reproduction: 3.2 MiB complete flag in bytes
    big_flag = b"prefix " + b"ACME{" + (b"A" * 3_200_000) + b"}" + b" suffix"
    red_big = redact_flags_in_bytes(big_flag, custom_regex=pat, compiled_custom=compiled, deadline=enough_time())
    assert red_big.redacted_spans_count >= 1
    assert b"ACME{" not in red_big.redacted_bytes
    assert red_big.redacted_bytes.startswith(b"prefix ")
    assert red_big.redacted_bytes.endswith(b" suffix")
    assert set(red_big.redacted_bytes[7:-7]) == {ord("*")}

    # 2. 6.5 MiB multi-window flag across >=3 scan windows still scrubbed cleanly
    huge_flag = b"ACME{" + (b"B" * 6_500_000) + b"}"
    red_huge = redact_flags_in_bytes(huge_flag, custom_regex=pat, compiled_custom=compiled, deadline=enough_time())
    assert red_huge.redacted_spans_count >= 1
    assert set(red_huge.redacted_bytes) == {ord("*")}

    # 3. Unclosed >2.2 MiB prefix in text fails closed back to index 0 (never returns None)
    unclosed_text = "ACME{" + ("A" * 2_200_000)
    assert find_unclosed_flag_prefix_char_index(unclosed_text, compiled_custom=compiled) == 0
    assert (
        redact_forensics_text(unclosed_text, compiled_custom=compiled, trailing_truncated=True)
        == "[incomplete flag token redacted]"
    )

    # 4. Minimal prefix + multi-atom unbounded body >2.2 MiB still fails closed cleanly
    multi_quant = compile_safe_flag_regex(r"ACM:[A-Z]+_[0-9]+")
    assert multi_quant is not None
    huge_quant_tail = "noise!" + "ACM:" + ("A" * 2_200_000) + "_1"
    idx_q = find_unclosed_flag_prefix_char_index(
        huge_quant_tail, custom_regex=r"ACM:[A-Z]+_[0-9]+", compiled_custom=multi_quant
    )
    assert idx_q == 6

    # 5. Benign 4 MiB non-flag allowed chars (including partial-prefix-matching patterns) stay unredacted
    for benign_pat in (pat, r"(?:AAAA1|AAAA2|AAAA3|AAAA4)\{[A-Z]+\}"):
        benign_compiled = compile_safe_flag_regex(benign_pat)
        benign = b"A" * 4_000_000
        red_benign = redact_flags_in_bytes(
            benign,
            custom_regex=benign_pat,
            compiled_custom=benign_compiled,
            trailing_truncated=False,
            deadline=enough_time(),
        )
        assert red_benign.redacted_spans_count == 0
        assert red_benign.redacted_bytes == benign


def test_r91_post_r8_audit_03_utf16_left_capped_lookbehind_fails_closed(tmp_path: Path) -> None:
    """POST-R8-AUDIT-03: >2 MiB UTF-16LE/BE blobs hit left_capped across NUL high bytes and scrub cleanly."""
    pat = r"ACME\{[A-Z]+\}"
    compiled = compile_safe_flag_regex(pat)
    assert compiled is not None

    for codec, pad in (("utf-16-le", b""), ("utf-16-le", b"X"), ("utf-16-be", b""), ("utf-16-be", b"X")):
        blob_path = tmp_path / f"big_{codec}_{len(pad)}.bin"
        payload = pad + ("ACME{" + ("A" * 1_150_000) + "}").encode(codec)
        blob_path.write_bytes(payload)
        # Request tail slice ending right inside the huge flag (>2.2 MiB from start)
        slice_off = len(payload) - 128
        chunk, total_sz, _cands, spans = read_redacted_blob_slice(
            blob_path, slice_off, 128, compiled_custom=compiled
        )
        assert total_sz == len(payload)
        assert spans >= 1
        assert set(chunk) == {ord("*")}


def test_r91_post_r8_audit_04_double_nul_and_budget_fail_closed_fast(
    tmp_path: Path,
    monkeypatch: Any,
) -> None:
    """POST-R8-AUDIT-04: Double-NUL runs run at C speed and budget exhaustion never returns None."""
    pat = r"ACME\{[A-Z]+\}"
    compiled = compile_safe_flag_regex(pat)
    prof = _build_custom_profile_cached(pat)
    assert compiled is not None and prof is not None

    # 1. Exact equivalence across 1,000 random double-NUL / triple-NUL sequences
    rng = random.Random(91)
    choices = [65, 123, 0, 0, 0, 33, 32]
    for _ in range(1_000):
        arr = bytes(rng.choice(choices) for _ in range(120))
        s = rng.randint(0, 70)
        lim = rng.randint(s, 120)
        got = _extend_unbounded_run_right(arr, s, lim, prof)
        exp = s
        while exp < lim and _byte_in_unbounded_run(arr, exp, prof.allowed_ascii_bytes):
            exp += 1
        assert got == exp

    # 2. C-speed _extend_unbounded_run_right on 2 MiB double-NUL completes in well under 0.1s
    dbl_nul = b"A\x00\x00A" * 524_288
    t0 = time.monotonic()
    ext_end = _extend_unbounded_run_right(dbl_nul, 0, len(dbl_nul), prof)
    assert ext_end == len(dbl_nul)
    assert (time.monotonic() - t0) < 0.1

    # 3. search_forensics_strings C-speed extension on >2 MiB UTF-16LE file stays fast and safe
    u16_file = tmp_path / "u16_strings.bin"
    u16_file.write_bytes(("hello " + "ACME{" + "A" * 1_100_000 + "SECRET}").encode("utf-16-le"))
    t_str = time.monotonic()
    str_res, _cands = search_forensics_strings(u16_file, flag_regex=pat)
    # Linear C-speed extension on >2 MiB UTF-16LE completes well within 3s even on shared CI VMs
    assert (time.monotonic() - t_str) < 3.0
    for ent in str_res["entries"]:
        assert "SECRET" not in ent["value"]

    # 4. Budget exhaustion inside NFA MUST fail closed (never silently return None)
    monkeypatch.setattr(redaction, "_MAX_UNCLOSED_NFA_STEPS", 2)
    storm = "ACME:" * 50
    cut = find_unclosed_flag_prefix_char_index(storm, custom_regex=r"ACME:[A-Z]+:[A-Z]+")
    assert cut is not None and cut <= len(storm) - 5


def test_r91_64kib_chunk_boundaries_and_consumer_truncation_guards(tmp_path: Path) -> None:
    """Verify exact 64 KiB boundary NUL lookahead/lookbehind and fail-closed consumer redaction."""
    pat = r"ACME\{[A-Z]+\}"
    prof = _build_custom_profile_cached(pat)
    assert prof is not None

    # 1. Exact 64 KiB boundary double-NUL equivalence in _file_extend_unbounded_right / _left
    right_blob = b"A" * 65_534 + b"\x00\x00" + b"A" * 50
    assert _file_extend_unbounded_right(io.BytesIO(right_blob), 0, len(right_blob), len(right_blob), prof) == len(
        right_blob
    )
    left_blob = b"A" * 50 + b"\x00\x00" + b"A" * 65_534
    assert _file_extend_unbounded_left(io.BytesIO(left_blob), len(left_blob), 0, len(left_blob), prof) == 0

    # 2. PCAP DNS >253-char domain name does NOT leak unclosed truncated flag prefix
    lbl60 = b"\x3c" + (b"a" * 60)
    dns_flag = b"\x11CTF{dns_leak_253}"
    qname_wire = lbl60 * 4 + dns_flag + b"\x00"
    dns_msg = struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + qname_wire + struct.pack("!HH", 1, 1)
    dns_ev, dns_cands = _parse_dns_payload(dns_msg, is_tcp=False, pkt_truncated=False)
    assert dns_ev is not None
    assert "CTF{dns_leak_253}" in dns_cands
    assert "CTF{dns_l" not in dns_ev["queries"][0]

    # 3. PCAP HTTP status_code token redacts before 8-char truncation
    http_ev, http_cands = _parse_http_payload(b"HTTP/1.1 CTF{secret} OK\r\n", pkt_truncated=False)
    assert http_ev is not None
    assert "CTF{secret}" in http_cands
    assert "CTF{secr" not in http_ev["status_code"]

    # 4. WAV LIST/INFO subchunk truncated before sub_sz inside small LIST does NOT leak prefix
    fmt_body = struct.pack("<HHIIHH", 1, 1, 8000, 8000, 1, 8)
    fmt_chunk = b"fmt " + struct.pack("<I", len(fmt_body)) + fmt_body
    sub_hdr = b"INAM" + struct.pack("<I", 100) + b"hello CTF{cut_here"
    list_body = b"INFO" + sub_hdr
    list_chunk = b"LIST" + struct.pack("<I", len(list_body)) + list_body
    data_chunk = b"data" + struct.pack("<I", 4) + b"\x00\x00\x00\x00"
    riff_body = b"WAVE" + fmt_chunk + list_chunk + data_chunk
    wav_path = tmp_path / "trunc_sub.wav"
    wav_path.write_bytes(b"RIFF" + struct.pack("<I", len(riff_body)) + riff_body)
    wav_meta, _ = _parse_riff_wave(wav_path, compiled_custom=None)
    assert "CTF{cut_here" not in wav_meta["info_tags"]["INAM"]
