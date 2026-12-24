"""Wave R11.1 adversarial security regression tests: redaction, masking sentinels, PCAP, ExifTool, triage, WAV, and logging."""

from __future__ import annotations

import re
import struct
import time
from pathlib import Path

import pytest

from app.core.crypto import mask_flag
from app.core.logging import _redact_string_with_patterns
from engines.file_analyzer.analyzer import extract_strings_and_iocs, sanitize_exiftool_stdout
from engines.flags import (
    is_already_masked_flag,
    mask_flag_for_challenge,
    redact_flags_in_text,
    validate_safe_flag_regex,
)
from engines.forensics.audio_stego import run_audio_forensics
from engines.forensics.pcap import _parse_http_payload, _scrub_orphaned_gap_suffix, run_pcap_forensics
from engines.forensics.redaction import redact_flags_in_bytes, redact_forensics_text
from engines.forensics.triage import search_forensics_strings


def _build_pcap_udp_snaplen_bytes(payload: bytes, extra_orig_len: int) -> bytes:
    """Build a minimal Ethernet+IPv4+UDP PCAP whose caplen < origlen."""
    udp_hdr = struct.pack("!HHHH", 12345, 5353, 8 + len(payload) + extra_orig_len, 0)
    ip_total = 20 + len(udp_hdr) + len(payload) + extra_orig_len
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, ip_total, 1, 0, 64, 17, 0, b"\x0a\x00\x00\x01", b"\x0a\x00\x00\x02")
    eth_hdr = b"\x00" * 12 + b"\x08\x00"
    cap_pkt = eth_hdr + ip_hdr + udp_hdr + payload
    orig_len = len(cap_pkt) + extra_orig_len
    ghdr = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    phdr = struct.pack("<IIII", 1, 0, len(cap_pkt), orig_len)
    return ghdr + phdr + cap_pkt


def _build_pcap_tcp_gap_bytes() -> bytes:
    """Build a minimal Ethernet+IPv4+TCP PCAP with a sequence gap severing 'hello CT' -> 'F{secret_p1 p2}'."""
    ghdr = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    eth_hdr = b"\x00" * 12 + b"\x08\x00"
    pkts = []
    for seq, data in ((100, b"hello CT"), (110, b"F{secret_p1 p2}")):
        tcp_hdr = struct.pack("!HHIIBBHHH", 4444, 80, seq, 1, 0x50, 0x18, 65535, 0, 0)
        ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + 20 + len(data), 1, 0, 64, 6, 0, b"\x0a\x00\x00\x01", b"\x0a\x00\x00\x02")
        frame = eth_hdr + ip_hdr + tcp_hdr + data
        pkts.append(struct.pack("<IIII", 1, 0, len(frame), len(frame)) + frame)
    return ghdr + b"".join(pkts)


def test_r111_utf16_unclosed_prefix_independence_and_dense_budget() -> None:
    """POST-R10-AUDIT-01: dirty default prefix never shadows custom UTF-16 unclosed prefix; dense matches stay <=0.5s."""
    for codec in ("utf-16-le", "utf-16-be"):
        payload = ("xCTF{noise\x01" + "ACME:SECRET_LEAK").encode(codec)
        res = redact_flags_in_bytes(
            payload,
            custom_regex=r"ACME:[A-Z_]+\}",
            trailing_truncated=True,
        )
        assert res.redacted_spans_count >= 1
        assert "SECRET_LEAK" not in res.redacted_bytes.decode(codec, errors="ignore")

        # Budget-expired notice before unclosed custom prefix must still scrub fail-closed
        payload_notice = ("[incomplete flag token redacted] " + "ACME:SECRET_LEAK").encode(codec)
        res2 = redact_flags_in_bytes(
            payload_notice,
            custom_regex=r"ACME:[A-Z_]+\}",
            trailing_truncated=True,
        )
        assert "SECRET_LEAK" not in res2.redacted_bytes.decode(codec, errors="ignore")

    t0 = time.monotonic()
    dense = redact_flags_in_bytes(b"A:1," * 1_000_000, custom_regex=r"A:[0-9]+")
    elapsed = time.monotonic() - t0
    assert elapsed < 0.5
    assert dense.redacted_spans_count >= 1


def test_r111_original_span_union_and_stored_legacy_rules(tmp_path: Path) -> None:
    marker = "ABCD"
    token = "CTF" + chr(123) + marker + chr(125)
    for partial in ("CTF", marker[:2]):
        assert marker not in redact_flags_in_text(token, custom_regex=partial)
        assert marker not in _redact_string_with_patterns(token, (re.compile(partial),))
    old_mask = "X_" + marker + chr(123) + "***REDACTED***" + chr(125)
    assert redact_flags_in_text(old_mask) == "***REDACTED***"
    assert marker not in _redact_string_with_patterns(old_mask, ())
    for codec in ("ascii", "utf-16-be", "utf-16-le"):
        masked = redact_flags_in_bytes(old_mask.encode(codec))
        assert marker.encode(codec) not in masked.redacted_bytes
        assert not masked.flag_candidates
    assert marker not in redact_forensics_text(token[:-1], custom_regex="CTF", trailing_truncated=True)
    data = b"start\x00" + ("VAL:" + marker).encode() + b"\x00finish"
    fixture = tmp_path / "stored-rules.bin"
    fixture.write_bytes(data)
    for legacy in (r"\AVAL:[A-Z]+\Z", r"^VAL:[A-Z]+$"):
        assert marker not in redact_flags_in_text(data.decode(), custom_regex=legacy)
        assert marker.encode() not in redact_flags_in_bytes(data, custom_regex=legacy).redacted_bytes
        analyzed = extract_strings_and_iocs(data, flag_regex=legacy)
        assert marker not in str(analyzed["entries"])
        assert "VAL:" + marker in analyzed["iocs"]["flag_candidates"]
        result, _ = search_forensics_strings(fixture, query=marker, flag_regex=legacy)
        assert result["total_matched"] == 0
    literal = "V^" + marker + "$"
    assert marker not in redact_flags_in_text(literal, custom_regex=r"^V\^[A-Z]+\$$")


@pytest.mark.parametrize("codec", ["utf-8", "utf-16-le", "utf-16-be"])
def test_r111_embedded_nul_masks_without_vaulting(codec: str) -> None:
    marker = "ABCD"
    data = ("CTF" + chr(123) + "body\x00" + marker + chr(125)).encode(codec)
    result = redact_flags_in_bytes(data)
    assert marker.encode(codec) not in result.redacted_bytes
    assert not any("\x00" in item for item in result.flag_candidates)
    assert marker not in str(extract_strings_and_iocs(data)["entries"])


def test_r111_pcap_http_bare_cr_strip_gap_and_udp_snaplen(tmp_path: Path) -> None:
    """POST-R10-AUDIT-02, 03, 14: HTTP bare CR & tail strip, TCP gap space suffix, and UDP snaplen truncation."""
    for field in (b"Host", b"User-Agent"):
        event, _ = _parse_http_payload(b"GET / HTTP/1.1\n" + field + b": CTF" + b"{opaque\n")
        assert event and "opaque" not in str(event)
    for codec in ("ascii", "utf-16-le", "utf-16-be"):
        fragment = "remaining words".encode(codec)
        assert _scrub_orphaned_gap_suffix(fragment) == b"*" * len(fragment)
    ev1, _ = _parse_http_payload(b"GET /?q=CTF{part1\rpart2} HTTP/1.1\r\n")
    assert ev1 is not None and "part1" not in ev1["uri"] and "part2" not in ev1["uri"]

    ev2, _ = _parse_http_payload(b"GET /?q=CTF{unclosed_space HTTP/1.1\r\n")
    assert ev2 is not None and "unclosed_space" not in ev2["uri"]

    ev3, _ = _parse_http_payload(b"GET / HTTP/1.1\rHost: CTF{host_cr\rsecret}\r\n")
    assert ev3 is not None and "host_cr" not in ev3["host"]

    assert _scrub_orphaned_gap_suffix(b"F{secret_p1 p2}") == b"***************"

    gap_pcap = tmp_path / "gap.pcap"
    gap_pcap.write_bytes(_build_pcap_tcp_gap_bytes())
    gap_res, _ = run_pcap_forensics(gap_pcap, mode="stream", stream_index=0)
    assert "p2}" not in gap_res["ascii_preview"]

    udp_pcap = tmp_path / "udp_snap.pcap"
    udp_pcap.write_bytes(_build_pcap_udp_snaplen_bytes(b"hello CTF{udp_snaplen_leak", extra_orig_len=50))
    udp_res, _ = run_pcap_forensics(udp_pcap, mode="stream", stream_index=0)
    assert "udp_snaplen_leak" not in udp_res["ascii_preview"]


def test_r111_anchors_rejected_and_triage_2_5m_plus_utf16_ctrl(tmp_path: Path) -> None:
    """POST-R10-AUDIT-04, 15, 16: reject string/line anchors; triage >2.5M extraction; UTF-16 control chars."""
    for bad_rx in (r"\AFLAG:[0-9]+", r"FLAG:[0-9]+\Z", r"^FLAG:[0-9]+", r"FLAG:[0-9]+$"):
        with pytest.raises(ValueError, match="anchors"):
            validate_safe_flag_regex(bad_rx)

    big_bin = tmp_path / "big_triage.bin"
    big_bin.write_bytes((b"aaaa " * 520_000) + b"CTF{missed_past_2_5M_in_triage}\n")
    _t_res, t_cands = search_forensics_strings(big_bin, query="")
    assert "CTF{missed_past_2_5M_in_triage}" in t_cands

    u16_res = extract_strings_and_iocs("aaa CTF{sec\x01ret} bbb".encode("utf-16-le"))
    joined_vals = " ".join(e["value"] for e in u16_res["entries"])
    assert "sec" not in joined_vals and "ret}" not in joined_vals


def test_r111_triage_batched_deadline_and_unbounded_candidate(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from types import SimpleNamespace
    from engines.forensics import triage

    source = tmp_path / "window.bin"
    marker = "VAL:" + "A" * 3000
    source.write_bytes(b"x" * 1_798_000 + marker.encode() + b" end")
    result, candidates = search_forensics_strings(source, flag_regex=r"VAL:[A-Z]+", query="AAAA")
    assert not result["total_matched"]
    assert candidates == [marker]

    source.write_bytes(b"test\n" * 100_000)
    ticks = iter([0.0] * 5)
    monkeypatch.setattr(triage, "time", SimpleNamespace(monotonic=lambda: next(ticks, 10.0)))
    result, _ = search_forensics_strings(source, encoding="ascii")
    assert result["budget_exhausted"] and result["scan_truncated"]
    assert result["entries"] == []


def test_r111_masked_sentinel_restriction_and_logging_order() -> None:
    """POST-R10-AUDIT-05, 21: restrict masked sentinel/prefix preservation; custom_pats before default in logging."""
    crafted = "ACME-LEAKED_SECRET{***REDACTED***}"
    assert is_already_masked_flag(crafted) is False
    assert mask_flag("F_SECR{secret_val}") == "***REDACTED***"
    assert mask_flag("CTF{secret_val}") == "CTF{***REDACTED***}"
    assert mask_flag_for_challenge("MYCTF{secret_val}", custom_regex=r"MYCTF\{[A-Za-z0-9_]+\}") == "MYCTF{***REDACTED***}"
    assert mask_flag_for_challenge("F_SECR{secret_val}", custom_regex=r"F_[A-Z]{4}\{[A-Z0-9_]+\}") == "***REDACTED***"
    assert redact_flags_in_text(crafted, custom_regex=r"ACME-[A-Za-z0-9_{}*]+") == "***REDACTED***"

    red_log = _redact_string_with_patterns(
        "ACME_SECR_CTF{BODY_999}",
        (re.compile(r"ACME_[A-Z]{4}_CTF\{[A-Z0-9_]+\}"),),
    )
    assert red_log == "[REDACTED]"


def test_r111_exiftool_strict_lf_and_wav_list_info_utf16(tmp_path: Path) -> None:
    """POST-R10-AUDIT-06, 17: ExifTool strict LF splitting and WAV LIST/INFO UTF-16 redaction."""
    exif_ok = sanitize_exiftool_stdout(
        "[EXIF]          Artist                          : CTF{valid_artist_secret}\n",
        json_output=False,
    )
    assert "valid_artist_secret" not in exif_ok and "CTF{***REDACTED***}" in exif_ok

    exif_colon = sanitize_exiftool_stdout(
        "[EXIF]          CTF{part1:secret_part2",
        json_output=False,
    )
    assert "secret_part2" not in exif_colon

    exif_out = sanitize_exiftool_stdout(
        "[EXIF]          Artist                          : CTF{part1\x0bpart2}\n",
        json_output=False,
    )
    assert "part1" not in exif_out and "part2" not in exif_out

    exif_cr = sanitize_exiftool_stdout(
        "[EXIF]          Artist                          : CTF{part1\rpart2}\n",
        json_output=False,
    )
    assert "part1" not in exif_cr and "part2" not in exif_cr

    wav_path = tmp_path / "info_u16.wav"
    info_val = "CTF{wav_u16_leak}".encode("utf-16-le")
    info_sub = b"INAM" + struct.pack("<I", len(info_val)) + info_val + (b"\x00" if len(info_val) & 1 else b"")
    list_chunk = b"LIST" + struct.pack("<I", 4 + len(info_sub)) + b"INFO" + info_sub
    fmt_chunk = b"fmt " + struct.pack("<IHHIIHH", 16, 1, 1, 8000, 8000, 1, 8)
    data_chunk = b"data" + struct.pack("<I", 4) + b"\x80\x80\x80\x80"
    riff_body = b"WAVE" + fmt_chunk + list_chunk + data_chunk
    wav_path.write_bytes(b"RIFF" + struct.pack("<I", len(riff_body)) + riff_body)
    wav_res, wav_cands = run_audio_forensics(wav_path)
    assert "CTF{wav_u16_leak}" in wav_cands
    assert "wav_u16_leak" not in str(wav_res)


def test_r111_reviewer_adversarial_bypasses(tmp_path: Path) -> None:
    """Adversarial regressions from R11.1 review: incomplete-notice substring, UTF-16 0x7F, UDP multi-pkt, UTF-16 gap, HTTP/1.x."""
    for raw in (
        b"CTF{[incomplete flag token redacted] SECRET}",
        "CTF{[incomplete flag token redacted] SECRET}".encode("utf-16-le"),
        "CTF{[incomplete flag token redacted] SECRET".encode("utf-16-le"),
    ):
        res = redact_flags_in_bytes(raw, trailing_truncated=True)
        assert res.redacted_spans_count >= 1
        assert b"SECRET" not in res.redacted_bytes and "SECRET" not in res.redacted_bytes.decode("utf-16-le", "ignore")

    u16_del = extract_strings_and_iocs("aaa CTF{sec\x7fret} bbb".encode("utf-16-le"))
    joined_del = " ".join(e["value"] for e in u16_del["entries"])
    assert "sec" not in joined_del and "ret}" not in joined_del

    # Multi-datagram UDP where packet 1 is snaplen-cut before packet 2's newline
    udp_multi = tmp_path / "udp_multi.pcap"
    ghdr = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    eth_hdr = b"\x00" * 12 + b"\x08\x00"
    pkts = []
    for pay, extra in ((b"hello CTF{udp_snaplen_leak", 40), (b"\nnext datagram", 0)):
        udp_h = struct.pack("!HHHH", 12345, 5353, 8 + len(pay) + extra, 0)
        ip_h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + 8 + len(pay) + extra, 1, 0, 64, 17, 0, b"\x0a\x00\x00\x01", b"\x0a\x00\x00\x02")
        fr = eth_hdr + ip_h + udp_h + pay
        pkts.append(struct.pack("<IIII", 1, 0, len(fr), len(fr) + extra) + fr)
    udp_multi.write_bytes(ghdr + b"".join(pkts))
    udp_res, _ = run_pcap_forensics(udp_multi, mode="stream", stream_index=0)
    assert "udp_snaplen_leak" not in udp_res["ascii_preview"]

    # UTF-16LE / UTF-16BE TCP gap suffix & leading-space suffix
    assert b"secret_p1" not in _scrub_orphaned_gap_suffix("F{secret_p1 p2}".encode("utf-16-le"))
    assert b"secret_p1" not in _scrub_orphaned_gap_suffix("F{secret_p1 p2}".encode("utf-16-be"))
    assert b"secret_p2" not in _scrub_orphaned_gap_suffix(b" secret_p2\r\n")
    assert b"secret_p2" not in _scrub_orphaned_gap_suffix(" secret_p2\r\n".encode("utf-16-le"))
    assert b"secret_p2" not in _scrub_orphaned_gap_suffix(" secret_p2\r\n".encode("utf-16-be"))

    # Lone-surrogate UTF-16 flag candidate must be valid UTF-8 (no UnicodeEncodeError)
    surr_res = redact_flags_in_bytes(b"C\x00T\x00F\x00{\x00s\x00e\x00c\x00\x00\xd8r\x00e\x00t\x00}\x00")
    assert surr_res.redacted_spans_count >= 1
    for cand in surr_res.flag_candidates:
        cand.encode("utf-8")

    # HTTP/1.1 non-space delimiter
    ev_tab, _ = _parse_http_payload(b"HTTP/1.1\t200\tCTF{part1 part2}\r\n")
    assert ev_tab is None or "part2}" not in str(ev_tab)


def test_utf16_gap_suffix_does_not_end_inside_a_code_unit():
    for codec in ("utf-16-le", "utf-16-be"):
        for codepoint in (0x010A, 0x010D, 0x017D):
            raw = ("ab" + chr(codepoint) + "synthetic").encode(codec)
            assert "synthetic".encode(codec) not in _scrub_orphaned_gap_suffix(raw)
