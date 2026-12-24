"""Phase 8 Wave R7 (Batch R7.1) regression tests for POST-R6-AUDIT-01, POST-R6-AUDIT-02, and POST-R6-AUDIT-05:
- POST-R6-AUDIT-01: Linear-time Thompson NFA unclosed-flag-prefix scanner preserves UTF-8, UTF-16LE/BE,
  alternation, incomplete-prefix, and non-match semantics without O(N^2) slicing or DP blowup.
- POST-R6-AUDIT-02: RSA attacks & factorization enforce cooperative monotonic deadlines, Pollard's rho
  bit-length caps, and integer Newton root extraction.
- POST-R6-AUDIT-05 (FINAL-AUDIT-04 Zstd parity): Zstandard extraction enforces a 32 MiB max_window_size
  cap and rejects oversized streaming window frames cleanly.
"""

from __future__ import annotations

from pathlib import Path
import time

from fastapi.testclient import TestClient
import pytest
import zstandard as zstd

from engines.crypto.rsa import integer_nth_root, run_rsa_toolkit
from engines.forensics.archives import (
    MAX_ZSTD_DECOMPRESS_WINDOW_BYTES,
    extract_forensics_archive,
)
from engines.forensics.redaction import (
    find_unclosed_flag_prefix_char_index,
    redact_flags_in_bytes,
)


def test_r71_post_r6_audit_01_linear_unclosed_prefix_semantics_utf8_utf16_and_perf() -> None:
    """POST-R6-AUDIT-01: Linear-time NFA preserves exact prefix semantics and avoids O(N^2) stall."""
    # 1. Simple brace custom regex semantics
    simple_rx = r"ACME\{[A-Za-z0-9_]+\}"
    assert find_unclosed_flag_prefix_char_index("noise ACME{partial_secret", custom_regex=simple_rx) == 6
    assert find_unclosed_flag_prefix_char_index("noise ACME{done} trailing", custom_regex=simple_rx) is None
    assert find_unclosed_flag_prefix_char_index("noise AC", custom_regex=simple_rx) == 6
    # Single char 'A' alone does not trigger false positive (min_prefix_len == 2)
    assert find_unclosed_flag_prefix_char_index("noise A", custom_regex=simple_rx) is None

    # 2. Multi-character literal alternation semantics (including mid-branch partial prefixes)
    alt_rx = r"(?:AAAA|BBBB)\{[A-Z0-9_]+\}"
    assert find_unclosed_flag_prefix_char_index("xxAAA", custom_regex=alt_rx) == 2
    assert find_unclosed_flag_prefix_char_index("xxBBBB{UNCLOSED", custom_regex=alt_rx) == 2
    assert find_unclosed_flag_prefix_char_index("xxBBBB{CLOSED}zz", custom_regex=alt_rx) is None
    assert find_unclosed_flag_prefix_char_index("xxAABA", custom_regex=alt_rx) is None

    # 3. UTF-8 and UTF-16LE / UTF-16BE (even & odd alignments) unclosed-prefix scrubbing at right boundary
    raw_u8 = b"prefix ACME{cut_here"
    res_u8 = redact_flags_in_bytes(raw_u8, custom_regex=simple_rx, trailing_truncated=True)
    assert b"ACME{" not in res_u8.redacted_bytes
    assert b"cut_here" not in res_u8.redacted_bytes
    assert res_u8.redacted_bytes.startswith(b"prefix ")

    for codec in ("utf-16-le", "utf-16-be"):
        for pad in (b"", b"Z"):
            raw_u16 = pad + "head BBBB{SECRET_CUT".encode(codec)
            res_u16 = redact_flags_in_bytes(raw_u16, custom_regex=alt_rx, trailing_truncated=True)
            assert "BBBB{".encode(codec) not in res_u16.redacted_bytes
            assert "SECRET_CUT".encode(codec) not in res_u16.redacted_bytes
            assert len(res_u16.redacted_bytes) == len(raw_u16)

    # 4. Performance: worst-case large runs of first-char 'A' must stay strictly linear (< 1.0s)
    t0 = time.monotonic()
    idx_simple = find_unclosed_flag_prefix_char_index("A" * 262_144, custom_regex=simple_rx)
    elapsed_simple = time.monotonic() - t0
    assert idx_simple is None
    assert elapsed_simple < 1.0, f"Simple regex linear scan too slow: {elapsed_simple:.3f}s"

    t1 = time.monotonic()
    idx_alt = find_unclosed_flag_prefix_char_index("A" * 65_536, custom_regex=alt_rx)
    elapsed_alt = time.monotonic() - t1
    # Last 4 'A's ("AAAA") are a valid prefix of (?:AAAA|BBBB)\{...
    assert idx_alt == 65_536 - 4
    assert elapsed_alt < 1.0, f"Alternation regex linear scan too slow: {elapsed_alt:.3f}s"

    # Full byte-window redaction with trailing_truncated=True over 256 KiB of 'A's stays fast
    t2 = time.monotonic()
    res_big = redact_flags_in_bytes(b"A" * 262_144, custom_regex=alt_rx, trailing_truncated=True)
    elapsed_big = time.monotonic() - t2
    assert len(res_big.redacted_bytes) == 262_144
    assert elapsed_big < 1.5, f"Full byte redaction too slow: {elapsed_big:.3f}s"


def test_r71_post_r6_audit_02_rsa_cooperative_deadlines_bit_caps_and_newton_root(
    member_client: tuple[TestClient, str],
) -> None:
    """POST-R6-AUDIT-02: RSA operations enforce cooperative deadlines and bit caps without blocking."""
    mem_cli, mem_csrf = member_client
    headers = {"X-CSRF-Token": mem_csrf}

    # 1. Exact Newton integer_nth_root verification across small and large cubes/17th powers
    for base, exp in ((0, 3), (1, 3), (123456789, 3), ((1 << 200) + 12345, 17)):
        val = base**exp
        root, exact = integer_nth_root(val, exp)
        assert root == base and exact is True
        if val > 1:
            r_minus, ex_minus = integer_nth_root(val - 1, exp)
            assert r_minus == base - 1 and ex_minus is False

    # 2. 8192-bit odd composite modulus on trial_division skips Pollard's rho fast (< 1.5s vs ~30s before)
    big_n = (1 << 8191) + 123456789  # odd 8192-bit number
    t0 = time.monotonic()
    res_rho = run_rsa_toolkit("trial_division", {"n": str(big_n), "e": "65537"})
    elapsed_rho = time.monotonic() - t0
    assert elapsed_rho < 2.0, f"8192-bit trial_division exceeded budget: {elapsed_rho:.3f}s"
    assert res_rho["succeeded"] is False
    assert any("safety cap" in s or "budget" in s.lower() for s in res_rho["derivation_steps"])

    # 3. 8192-bit Fermat stays strictly within cooperative deadline
    t1 = time.monotonic()
    res_fermat = run_rsa_toolkit("fermat", {"n": str(big_n), "e": "65537"}, budget_seconds=0.25)
    elapsed_fermat = time.monotonic() - t1
    assert elapsed_fermat < 1.0, f"8192-bit fermat exceeded budget: {elapsed_fermat:.3f}s"
    assert res_fermat["succeeded"] is False

    # 4. API endpoint returns bounded 200 cleanly on 8192-bit trial_division
    t2 = time.monotonic()
    api_resp = mem_cli.post(
        "/api/v1/crypto/rsa",
        json={"attack": "trial_division", "n": str(big_n), "e": "65537"},
        headers=headers,
    )
    assert api_resp.status_code == 200, api_resp.text
    assert time.monotonic() - t2 < 2.5
    assert api_resp.json()["succeeded"] is False

    # 5. Normal CTF RSA trial_division still recovers prime factors & plaintext accurately
    p_small, q_small = 10007, 10009
    n_small = p_small * q_small
    m_small = 424242
    c_small = pow(m_small, 65537, n_small)
    ok_res = run_rsa_toolkit("trial_division", {"n": str(n_small), "e": "65537", "c": str(c_small)})
    assert ok_res["succeeded"] is True
    assert ok_res["decryption_verified"] is True
    assert ok_res["m_int"] == str(m_small)


def test_r71_post_r6_audit_05_zstd_window_limit_blocks_oversized_frame(
    tmp_path: Path,
    member_client: tuple[TestClient, str],
) -> None:
    """POST-R6-AUDIT-05: Zstandard extraction enforces 32 MiB max_window_size and rejects 128 MiB frames."""
    assert MAX_ZSTD_DECOMPRESS_WINDOW_BYTES == 32 * 1024 * 1024

    # 1. Valid normal .zst extracts cleanly
    normal_zst = zstd.ZstdCompressor().compress(b"hello normal r71 zstd payload\n")
    ok_path = tmp_path / "valid.txt.zst"
    ok_path.write_bytes(normal_zst)
    ok_out = extract_forensics_archive(ok_path, "valid.txt.zst")
    assert len(ok_out.extracted) == 1
    assert ok_out.extracted[0].scrubbed_bytes == b"hello normal r71 zstd payload\n"

    # 2. Streaming Zstd frame declaring window_log=27 (128 MiB > 32 MiB cap) fails closed
    import io

    params = zstd.ZstdCompressionParameters(window_log=27, write_content_size=False)
    buf = io.BytesIO()
    with zstd.ZstdCompressor(compression_params=params).stream_writer(buf, closefd=False) as w:
        w.write(b"tiny payload with 128 MiB declared window")
    bomb_zst = buf.getvalue()
    bomb_path = tmp_path / "huge_window.zst"
    bomb_path.write_bytes(bomb_zst)

    with pytest.raises(ValueError, match="ZST"):
        extract_forensics_archive(bomb_path, "huge_window.zst")

    # 3. API endpoint returns safe HTTP 400 (never 500 or path leak)
    mem_cli, mem_csrf = member_client
    headers = {"X-CSRF-Token": mem_csrf}
    ch = mem_cli.post(
        "/api/v1/challenges",
        json={"title": "R71ZstdWindow", "category": "forensics"},
        headers=headers,
    ).json()
    cid = str(ch["id"])
    up = mem_cli.post(
        f"/api/v1/challenges/{cid}/files",
        files={"file": ("huge_window.zst", bomb_zst, "application/zstd")},
        headers=headers,
    )
    assert up.status_code == 201
    fid = str(up.json()["id"])

    ext_resp = mem_cli.post(
        f"/api/v1/forensics/challenges/{cid}/files/{fid}/archive",
        json={"mode": "extract"},
        headers=headers,
    )
    assert ext_resp.status_code == 400
    assert ext_resp.headers.get("Cache-Control") == "no-store"
    assert "/blobs/" not in ext_resp.text
