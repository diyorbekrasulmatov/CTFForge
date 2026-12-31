"""Phase 8 Wave R10 (Batch R10.1) regression tests for redaction CPU limits, PCAP, UTF-8, and bypasses.

Covers:
- POST-R9-AUDIT-01 (POST-R8-AUDIT-04 / POST-R7-AUDIT-01 / POST-R6-AUDIT-01):
  Anchor-loop spin elimination and cooperative cross-window fail-closed deadlines.
- POST-R9-AUDIT-04:
  PCAP HTTP request/response unclosed flag redaction across unfragmented TCP segments.
- POST-R9-AUDIT-09:
  Default flag splitting on tabs (\\t) and non-ASCII UTF-8 bytes in analyzer.py & triage.py.
- POST-R9-AUDIT-10 (POST-R8-AUDIT-01):
  Custom flag bypass via .endswith("{***REDACTED***}") across text, bytes, and candidates.
- POST-R9-AUDIT-11:
  Short (< 8 B / < 9 B odd-aligned) UTF-16 complete & truncated flag redaction.
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from engines.file_analyzer.analyzer import extract_strings_and_iocs
from engines.flags import extract_flag_candidates, is_already_masked_flag, redact_flags_in_text
from engines.forensics.pcap import _parse_http_payload
from engines.forensics.redaction import (
    _build_custom_profile_cached,
    find_unclosed_flag_prefix_char_index,
    read_redacted_blob_slice,
    redact_flags_in_bytes,
    redact_forensics_text,
)
from engines.forensics.triage import search_forensics_strings


def test_r101_anchor_loop_cpu_bounds_and_cross_window_fail_closed_deadline(tmp_path: Path) -> None:
    """POST-R9-AUDIT-01 / POST-R8-AUDIT-04: Eliminate colon anchor-loop spins and enforce fail-closed budgets."""
    # Pattern where ':' appears in rest_chars must prefer disjoint '0' anchor or direct prefix_re
    prof_zero = _build_custom_profile_cached(r"0:[A-Z:]+")
    assert prof_zero is not None
    assert prof_zero.prefix_anchor_ch == "0"

    prof_overlap = _build_custom_profile_cached(r"ACME:[A-Z]+:[A-Z]+")
    assert prof_overlap is not None
    assert prof_overlap.prefix_anchor_ch is None

    # Previously 1.80s (4 MiB UTF-16 colons) and 2.58s (10 MB double-NUL)
    # Each scan gets the time that is asserted below. With the shorter default budget, a slow or busy
    # computer masks the unscanned rest, as intended, and the span counts would say nothing about the scan.
    t0 = time.monotonic()
    r_col = redact_flags_in_bytes(
        b":\x00" * 2_097_152, custom_regex=r"0:[A-Z:]+", trailing_truncated=True, deadline=t0 + 0.75
    )
    dt_col = time.monotonic() - t0
    assert dt_col < 0.75
    assert r_col.redacted_spans_count == 0

    t0 = time.monotonic()
    r_dnul = redact_flags_in_bytes(
        b"A\x00\x00A" * 2_500_000, custom_regex=r"ACME\{[A-Z]+\}", trailing_truncated=True, deadline=t0 + 1.0
    )
    dt_dnul = time.monotonic() - t0
    assert dt_dnul < 1.0
    assert r_dnul.redacted_spans_count == 0

    # Previously 6.34s (16 MiB UTF-16 colon slice) and 4.44s (16 MiB ACME: slice)
    p_u16_col = tmp_path / "u16_colons.bin"
    p_u16_col.write_bytes(b":\x00" * 8_388_608)
    t0 = time.monotonic()
    sl_col, total_col, _, spans_col = read_redacted_blob_slice(
        p_u16_col, 0, p_u16_col.stat().st_size, custom_regex=r"0:[A-Z:]+", deadline=t0 + 1.0
    )
    assert time.monotonic() - t0 < 1.0
    assert total_col == 16_777_216
    assert spans_col == 0
    assert sl_col[:32] == (b":\x00" * 16)

    p_acme = tmp_path / "acme_storm.bin"
    p_acme.write_bytes(b"ACME:" * 3_355_443)
    t0 = time.monotonic()
    sl_acme, _, _, spans_acme = read_redacted_blob_slice(
        p_acme, 0, p_acme.stat().st_size, custom_regex=r"ACME:[A-Z]+:[A-Z]+"
    )
    assert time.monotonic() - t0 < 1.6
    assert spans_acme >= 1
    assert b"ACME:ACME:" not in sl_acme

    # Tight deadline must fail closed across remaining unscanned tail (never leak trailing flag)
    secret_tail = b"CTF{must_not_leak_when_budget_expires}"
    p_tight = tmp_path / "tight.bin"
    p_tight.write_bytes(b"B" * 2_097_152 + secret_tail)
    sl_tight, _, _, spans_tight = read_redacted_blob_slice(
        p_tight,
        0,
        p_tight.stat().st_size,
        deadline=time.monotonic() - 0.01,
    )
    assert spans_tight >= 1
    assert b"CTF{" not in sl_tight

    # Sanity check real unclosed prefix still works when ':' is in body
    assert find_unclosed_flag_prefix_char_index("xyz0:SECRET:TOK", custom_regex=r"0:[A-Z:]+") == 3
    assert find_unclosed_flag_prefix_char_index("xyzACME:SEC:TOK", custom_regex=r"ACME:[A-Z]+:[A-Z]+") == 3


def test_r101_pcap_http_split_across_unfragmented_tcp_segments() -> None:
    """POST-R9-AUDIT-04: Unterminated HTTP request/status/header lines scrub unclosed flags without snaplen cut."""
    ev_uri, c_uri = _parse_http_payload(b"GET /?secret=CTF{split_tcp_pkt1", pkt_truncated=False)
    assert ev_uri is not None
    assert "CTF{" not in ev_uri["uri"]
    assert "[incomplete flag token redacted]" in ev_uri["uri"]
    assert c_uri == []

    ev_host, _ = _parse_http_payload(b"GET / HTTP/1.1\r\nHost: CTF{split_host", pkt_truncated=False)
    assert ev_host is not None
    assert "CTF{" not in ev_host["host"]

    ev_ua, _ = _parse_http_payload(b"GET / HTTP/1.1\r\nUser-Agent: CTF{split_ua", pkt_truncated=False)
    assert ev_ua is not None
    assert "CTF{" not in ev_ua["user_agent"]

    ev_resp, _ = _parse_http_payload(b"HTTP/1.1 200 OK_CTF{split_reason", pkt_truncated=False)
    assert ev_resp is not None
    assert "CTF{" not in ev_resp["reason"]

    # Normal terminated HTTP packet without flags remains clean
    ev_ok, _ = _parse_http_payload(
        b"GET /index.html HTTP/1.1\r\nHost: example.org\r\nUser-Agent: curl/8.0\r\n\r\n",
        pkt_truncated=False,
    )
    assert ev_ok == {
        "kind": "request",
        "method": "GET",
        "host": "example.org",
        "uri": "/index.html",
        "user_agent": "curl/8.0",
    }


def test_r101_strings_tab_and_non_ascii_utf8_flag_splitting(tmp_path: Path) -> None:
    """POST-R9-AUDIT-09: Tabs and non-ASCII UTF-8/UTF-16 sequences inside flags never split and leak halves."""
    tab_buf = b"prefix CTF{part1\tpart2} suffix"
    st_tab = extract_strings_and_iocs(tab_buf)
    assert [e["value"] for e in st_tab["entries"]] == ["prefix CTF{***REDACTED***} suffix"]
    assert st_tab["iocs"]["flag_candidates"] == ["CTF{part1\tpart2}"]

    utf8_buf = "prefix CTF{part1\u00e9part2} suffix".encode("utf-8")
    st_utf = extract_strings_and_iocs(utf8_buf)
    joined_entries = " ".join(e["value"] for e in st_utf["entries"])
    assert "part1" not in joined_entries and "part2" not in joined_entries and "CTF{" not in joined_entries
    assert st_utf["iocs"]["flag_candidates"] == ["CTF{part1\u00e9part2}"]

    # Short trailing fragment after non-ASCII byte (< min_len) must still scrub the first half
    short_tail_buf = "prefix CTF{part1\u00e9}".encode("utf-8")
    st_short = extract_strings_and_iocs(short_tail_buf)
    assert "part1" not in str(st_short["entries"]) and "CTF{" not in str(st_short["entries"])

    fp = tmp_path / "split_utf.bin"
    fp.write_bytes(utf8_buf + b"\x00" + "lead CTF{u16\u00e9body} end".encode("utf-16-le"))
    tr, tr_cands = search_forensics_strings(fp, encoding="both")
    tr_text = " ".join(e["value"] for e in tr["entries"])
    assert "part1" not in tr_text and "part2" not in tr_text
    assert "u16" not in tr_text and "body" not in tr_text
    assert "CTF{part1\u00e9part2}" in tr_cands
    assert "CTF{u16\u00e9body}" in tr_cands


def test_r101_redacted_suffix_bypass_and_short_utf16_buffers() -> None:
    """POST-R9-AUDIT-10 & POST-R9-AUDIT-11: Exact masked sentinel check and <8 B UTF-16 scanning."""
    pat = r"ACME:[A-Za-z0-9_{}*]+"
    bypass_payload = "ACME:LEAKED_SECRET_{***REDACTED***}"

    assert is_already_masked_flag("CTF{***REDACTED***}") is True
    assert is_already_masked_flag("***REDACTED***") is True
    assert is_already_masked_flag(bypass_payload) is False
    assert is_already_masked_flag("ACME{LEAKED_{***REDACTED***}") is False

    assert "LEAKED_SECRET" not in redact_flags_in_text(bypass_payload, custom_regex=pat)
    assert "LEAKED_SECRET" not in redact_forensics_text(bypass_payload, custom_regex=pat)
    assert extract_flag_candidates(bypass_payload, custom_regex=pat) == [bypass_payload]
    bytes_res = redact_flags_in_bytes(bypass_payload.encode("ascii"), custom_regex=pat)
    assert bytes_res.redacted_spans_count == 1
    assert b"LEAKED_SECRET" not in bytes_res.redacted_bytes

    # Multi-level custom regex allowing braces still redacts {***REDACTED***} suffix payloads
    pat_brace = r"ACME:\{[A-Za-z0-9_{}*]+!"
    brace_payload = "ACME:{LEAKED_{***REDACTED***}!"
    assert "LEAKED" not in redact_flags_in_text(brace_payload, custom_regex=pat_brace)

    # Genuine already-masked tokens remain idempotent
    assert redact_flags_in_text("flag=CTF{***REDACTED***}", custom_regex=pat) == "flag=CTF{***REDACTED***}"
    assert extract_flag_candidates("CTF{***REDACTED***}", custom_regex=pat) == []

    # Short <8 B / <9 B odd-aligned UTF-16 complete & truncated flags
    r_even = redact_flags_in_bytes("F:9".encode("utf-16-le"), custom_regex=r"F:[0-9]+")
    assert r_even.redacted_spans_count == 1 and r_even.redacted_bytes == b"*" * 6

    r_odd = redact_flags_in_bytes(b"X" + "F:9".encode("utf-16-le"), custom_regex=r"F:[0-9]+")
    assert r_odd.redacted_spans_count == 1 and r_odd.redacted_bytes == b"X" + b"*" * 6

    r_be = redact_flags_in_bytes("F:9".encode("utf-16-be"), custom_regex=r"F:[0-9]+")
    assert r_be.redacted_spans_count == 1 and r_be.redacted_bytes == b"*" * 6

    r_trunc = redact_flags_in_bytes(
        "ACM".encode("utf-16-le"),
        custom_regex=r"ACME\{[A-Z]+\}",
        trailing_truncated=True,
    )
    assert r_trunc.redacted_spans_count == 1 and r_trunc.redacted_bytes == b"*" * 6


def test_r101_reviewer_feedback_fail_closed_bmp_http_spaces_alt_and_surrogate(
    monkeypatch: Any, tmp_path: Path
) -> None:
    """R10.1 reviewer feedback: cover mid-finditer full-window fail-closed, UTF-16 BMP/shift, HTTP space/LF, alt overlap, mid-surrogate."""
    # Blocking #1: Mid-finditer deadline expiry must scrub [base_offset, base_offset+len(window)), not leave [base_offset, b_end)
    from engines.forensics import redaction as red_mod

    seq = iter([100.0, 100.0, 101.0, 101.0, 101.0, 101.0])
    monkeypatch.setattr(red_mod.time, "monotonic", lambda: next(seq, 101.0))
    poc_buf = b"CTF{SECRET_LEAKED} " + (b"A:1 " * 1024) + b" tail"
    poc_res = redact_flags_in_bytes(poc_buf, custom_regex=r"A:[0-9]+", deadline=100.5)
    assert b"CTF{" not in poc_res.redacted_bytes
    assert b"SECRET_LEAKED" not in poc_res.redacted_bytes

    # Blocking #2: UTF-16 BMP non-ASCII split ('中' = 0x2d 0x4e), pure-ASCII UTF-16LE odd shift, UTF-16BE odd unclosed shift
    bmp_u16 = "prefix CTF{part1_secret\u4e2dpart2_secret} suffix".encode("utf-16-le")
    st_bmp = extract_strings_and_iocs(bmp_u16)
    assert "part1_secret" not in str(st_bmp["entries"]) and "part2_secret" not in str(st_bmp["entries"])
    assert "CTF{part1_secret\u4e2dpart2_secret}" in st_bmp["iocs"]["flag_candidates"]

    u16be_raw = "hello CTF{utf16be_leak_in_analyzer}".encode("utf-16-be")
    st_be = extract_strings_and_iocs(u16be_raw)
    assert "utf16be_leak" not in str(st_be["entries"])

    f_u16 = tmp_path / "u16_shifts.bin"
    f_u16.write_bytes("CTF{triage_u16le_leak}".encode("utf-16-le"))
    tr_le, tr_le_cands = search_forensics_strings(f_u16, encoding="both")
    assert "triage_u16le_leak" not in str(tr_le["entries"])
    assert "CTF{triage_u16le_leak}" in tr_le_cands

    f_bmp = tmp_path / "u16_bmp.bin"
    f_bmp.write_bytes(bmp_u16)
    tr_bmp, tr_bmp_cands = search_forensics_strings(f_bmp, encoding="both")
    assert "part1_secret" not in str(tr_bmp["entries"]) and "part2_secret" not in str(tr_bmp["entries"])
    assert "CTF{part1_secret\u4e2dpart2_secret}" in tr_bmp_cands

    # Blocking #3: PCAP HTTP space-split and bare-LF lines
    ev_sp, c_sp = _parse_http_payload(b"GET /?q=CTF{part1 part2} HTTP/1.1\r\n", pkt_truncated=False)
    assert ev_sp is not None and "part1" not in ev_sp["uri"] and "part2" not in ev_sp["uri"]
    assert "CTF{part1 part2}" in c_sp

    ev_sp_u, _ = _parse_http_payload(b"GET /?q=CTF{part1 part2", pkt_truncated=False)
    assert ev_sp_u is not None and "part1" not in ev_sp_u["uri"] and "part2" not in ev_sp_u["uri"]

    ev_lf, _ = _parse_http_payload(b"GET /?q=CTF{part1\nHost: CTF{part2", pkt_truncated=False)
    assert ev_lf is not None and "CTF{" not in ev_lf["host"] and "CTF{" not in ev_lf["uri"]

    ev_rsp, c_rsp = _parse_http_payload(b"HTTP/1.1 CTF{part1 part2} OK\r\n", pkt_truncated=False)
    assert ev_rsp is not None and "part1" not in ev_rsp["status_code"] and "part2" not in ev_rsp["reason"]
    assert "CTF{part1 part2}" in c_rsp

    # Blocking #4: Alternation with overlapping shorter branch finds earliest prefix start (including multi-anchor overlap)
    assert find_unclosed_flag_prefix_char_index("BAFOO", custom_regex=r"(?:FOO|BAFOOZ)[0-9]+") == 0
    assert find_unclosed_flag_prefix_char_index("ACAB", custom_regex=r"A(?:B|CABB)[0-9]+") == 0
    assert find_unclosed_flag_prefix_char_index("0X0A", custom_regex=r"0(?:A|X0ABC)[A-Z]+") == 0
    assert find_unclosed_flag_prefix_char_index("0X0AB", custom_regex=r"0(?:A|X0ABC)[A-Z]+") == 0
    assert find_unclosed_flag_prefix_char_index("0A0X00X0ABCZ", custom_regex=r"0(?:A|X0ABC)[A-Z]{4,}") == 5
    assert redact_forensics_text(
        "0A0X00X0ABCZ", custom_regex=r"0(?:A|X0ABC)[A-Z]{4,}", trailing_truncated=True
    ) == "0A0X0[incomplete flag token redacted]"
    assert find_unclosed_flag_prefix_char_index("X000AB", custom_regex=r"(?:0|X00)0[A-Z]{3,}") == 0
    assert "X0" not in redact_forensics_text("X000AB", custom_regex=r"(?:0|X00)0[A-Z]{3,}", trailing_truncated=True)
    assert find_unclosed_flag_prefix_char_index("X1191A", custom_regex=r"(?:1|X119)1[A-Z]{2,}") == 0
    assert redact_forensics_text(
        "X1191A", custom_regex=r"(?:1|X119)1[A-Z]{2,}", trailing_truncated=True
    ) == "[incomplete flag token redacted]"
    assert "BA" not in redact_forensics_text("BAFOO", custom_regex=r"(?:FOO|BAFOOZ)[0-9]+", trailing_truncated=True)

    # Non-Blocking #1: Mid-surrogate emoji truncation in UTF-16LE fails closed
    u16_surr = "CTF{secret_part1\U0001f600}".encode("utf-16-le")[:-4]
    r_surr = redact_flags_in_bytes(u16_surr, trailing_truncated=True)
    assert r_surr.redacted_spans_count >= 1
    assert b"C\x00T\x00F\x00" not in r_surr.redacted_bytes and b"s\x00e\x00c\x00" not in r_surr.redacted_bytes

