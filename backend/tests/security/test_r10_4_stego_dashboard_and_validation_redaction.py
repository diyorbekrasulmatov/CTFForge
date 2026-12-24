"""Phase 8 Wave R10 (Batch R10.4) regression tests for stego 16 KiB boundary, dashboard/text prebrace scrubbing, and validation redaction.

Covers:
- POST-R9-AUDIT-13: image_stego.py bit_plane=0 & repair_png_ihdr_preview() pass trailing_truncated=True when
  channel LSB bitstreams exceed MAX_LSB_EXTRACT_BYTES (16,384 bytes), preventing split-flag leaks.
- POST-R9-AUDIT-14:
  * dashboard_summary() scrubs recent_challenges and recent_findings titles via _scrub_challenge_text(),
    eliminating nonliteral custom pre-brace sentinel leaks (e.g., F_SECR{***REDACTED***}).
  * _scrub_challenge_text() handles >2.5M inputs + short max_output_chars without leaking raw or partial
    nonliteral pre-brace prefixes before _scrub_masked_nondefault_prebrace() runs.
  * _sanitize_validation_errors() redacts loc, msg, and ctx strings BEFORE truncating to 128/256 chars.
"""

from __future__ import annotations

import base64
import io
import struct
import zlib
from pathlib import Path

import numpy as np
from fastapi import FastAPI
from fastapi.testclient import TestClient
from PIL import Image

from app.api.v1.findings import _resolve_challenge_redactor, _scrub_challenge_text
from app.db.models import Challenge, Finding
from app.main import _sanitize_validation_errors
from engines.forensics.image_stego import (
    MAX_LSB_EXTRACT_BYTES,
    repair_png_ihdr_preview,
    run_image_forensics,
)


def _make_lsb_png_bytes(width: int, height: int, lsb_payload: bytes, offset_bytes: int) -> bytes:
    arr = np.zeros((height, width, 3), dtype=np.uint8)
    arr[:, :, :] = 128  # even pixel values (LSB=0)
    flat = arr.reshape(-1)
    bits = np.unpackbits(np.frombuffer(lsb_payload, dtype=np.uint8))
    start_bit = offset_bytes * 8
    flat[start_bit : start_bit + len(bits)] |= bits
    img = Image.fromarray(arr, mode="RGB")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def test_r104_image_stego_lsb_16k_boundary_scrubbed_in_bit_plane_and_ihdr_repair(tmp_path: Path) -> None:
    """POST-R9-AUDIT-13: Flag straddling MAX_LSB_EXTRACT_BYTES (16,384 B) in plane-0 LSB must be scrubbed."""
    # 256x256 RGB => 196,608 RGB LSB bits = 24,576 bytes (> 16,384)
    width = height = 256
    offset_bytes = MAX_LSB_EXTRACT_BYTES - 9  # "CTF{lsb_b" (9 B) inside window, "oundary_16k}" outside
    secret_flag = b"CTF{lsb_boundary_16k_flag}"
    png_bytes = _make_lsb_png_bytes(width, height, secret_flag, offset_bytes)

    p_lsb = tmp_path / "lsb_boundary.png"
    p_lsb.write_bytes(png_bytes)

    res_bp, _cands_bp = run_image_forensics(
        p_lsb,
        mode="bit_plane",
        channel="R",
        bit_plane=0,
    )
    assert res_bp["digital_lsb_flags_scrubbed"] >= 1

    # Corrupt stored IHDR width (256 -> 1) WITHOUT recomputing IHDR CRC so repair_png_ihdr_preview recovers width=256
    corrupted = bytearray(png_bytes)
    assert corrupted[12:16] == b"IHDR"
    struct.pack_into(">I", corrupted, 16, 1)
    p_ihdr = tmp_path / "ihdr_boundary.png"
    p_ihdr.write_bytes(bytes(corrupted))

    res_ihdr, _cands_ihdr = repair_png_ihdr_preview(p_ihdr)
    assert res_ihdr["repair_succeeded"] is True
    assert res_ihdr["recovered_width"] == width
    assert res_ihdr["recovered_height"] == height
    preview_url = res_ihdr.get("preview_data_url")
    assert isinstance(preview_url, str) and preview_url.startswith("data:image/png;base64,")
    raw_prev = base64.b64decode(preview_url.split(",", 1)[1])
    with Image.open(io.BytesIO(raw_prev)) as prev_img:
        prev_arr = np.array(prev_img.convert("RGB"), dtype=np.uint8)
        prev_lsb = np.packbits((prev_arr.reshape(-1) & 1)).tobytes()
        assert b"CTF{" not in prev_lsb
        assert b"lsb_boundary" not in prev_lsb


def test_r104_dashboard_and_oversized_nonliteral_prebrace_redaction(
    app: FastAPI,
    member_client: tuple[TestClient, str],
) -> None:
    """POST-R9-AUDIT-14: dashboard_summary and >2.5M / short-cap _scrub_challenge_text never leak nonliteral pre-braces."""
    mem_cli, mem_csrf = member_client
    headers = {"X-CSRF-Token": mem_csrf}

    nonliteral_rx = r"F_[A-Z]{4}\{[A-Z0-9_]+\}"
    created = mem_cli.post(
        "/api/v1/challenges",
        json={"title": "R104CleanTitle", "category": "misc", "flag_format_regex": nonliteral_rx},
        headers=headers,
    )
    assert created.status_code == 201
    cid = created.json()["id"]

    # Simulate persisted/masked challenge & finding titles containing nonliteral pre-brace tokens
    with app.state.session_factory() as db:
        import uuid as _uuid

        ch = db.get(Challenge, _uuid.UUID(cid))
        assert ch is not None
        ch.title = "Case F_SECR{***REDACTED***} Alpha F_PRIV{LEAK_TITLE}"
        finding = Finding(
            challenge_id=ch.id,
            title="Finding F_SECR{***REDACTED***} Beta F_CODE{FIND_LEAK}",
            category="forensics",
            content="body",
            severity="high",
            confidence="confirmed",
        )
        db.add(finding)
        db.commit()

        raw_rx, compiled_rx, has_nonlit = _resolve_challenge_redactor(ch)
        assert has_nonlit is True

        # >2.5M text + short max_output_chars must NOT skip pre-scrubbing or slice inside sentinel prefix
        big_prefix_leak = "F_SECR{TOP_SECRET_123}" + ("X" * 2_500_100)
        scrubbed_big = _scrub_challenge_text(
            big_prefix_leak,
            custom_regex=raw_rx,
            compiled_rx=compiled_rx,
            has_nonliteral_prebrace=has_nonlit,
            max_output_chars=15,
        )
        assert "F_SECR" not in scrubbed_big
        assert "TOP_SECRET" not in scrubbed_big
        assert len(scrubbed_big) <= 15

        sentinel_big = "F_SECR{***REDACTED***}" + ("Y" * 2_500_100)
        scrubbed_sentinel_big = _scrub_challenge_text(
            sentinel_big,
            custom_regex=raw_rx,
            compiled_rx=compiled_rx,
            has_nonliteral_prebrace=has_nonlit,
            max_output_chars=15,
        )
        assert "F_SECR" not in scrubbed_sentinel_big
        assert "***REDACTED***" in scrubbed_sentinel_big

        short_sentinel = _scrub_challenge_text(
            "prefix F_SECR{***REDACTED***}",
            custom_regex=raw_rx,
            compiled_rx=compiled_rx,
            has_nonliteral_prebrace=has_nonlit,
            max_output_chars=15,
        )
        assert "F_SECR" not in short_sentinel

    dash = mem_cli.get("/api/v1/dashboard/summary")
    assert dash.status_code == 200
    body = dash.json()
    ch_titles = [item["title"] for item in body["recent_challenges"] if item["id"] == cid]
    fd_titles = [item["title"] for item in body["recent_findings"] if item["challenge_id"] == cid]
    assert ch_titles and fd_titles
    for title in (*ch_titles, *fd_titles):
        assert "F_SECR" not in title
        assert "F_PRIV" not in title
        assert "F_CODE" not in title
        assert "LEAK_TITLE" not in title
        assert "FIND_LEAK" not in title
        assert "***REDACTED***" in title


def test_r104_validation_errors_redact_flags_before_length_capping() -> None:
    """POST-R9-AUDIT-14: _sanitize_validation_errors must redact before slicing loc (128), msg (256), and ctx (128)."""
    loc_straddle = ("A" * 124) + "CTF{loc_boundary_secret}"
    msg_straddle = ("B" * 252) + "CTF{msg_boundary_secret}"
    ctx_straddle = ("C" * 124) + "CTF{ctx_boundary_secret}"

    cleaned = _sanitize_validation_errors(
        [
            {
                "type": "value_error",
                "loc": ["body", loc_straddle],
                "msg": msg_straddle,
                "ctx": {"pattern": ctx_straddle},
            }
        ]
    )
    assert len(cleaned) == 1
    item = cleaned[0]
    assert len(item["loc"][1]) <= 128
    assert len(item["msg"]) <= 256
    assert len(item["ctx"]["pattern"]) <= 128
    for field_val in (item["loc"][1], item["msg"], item["ctx"]["pattern"]):
        assert "CTF{" not in field_val
        assert "secret" not in field_val


def test_r104_adversarial_stego_channel_late_offsets_nonbrace_split_and_4096_custom_validation(
    tmp_path: Path,
    app: FastAPI,
    member_client: tuple[TestClient, str],
) -> None:
    """Verify all 4 R10.4 reviewer blocking edge cases remain closed."""
    import re
    from app.core.logging import register_custom_flag_regex, unregister_custom_flag_regex

    # 1. Stego: flag starting at byte 16,381 ("CTF" before '{') in 256x256 RGB
    png_16381 = _make_lsb_png_bytes(256, 256, b"CTF{leak_before_brace_16k}", MAX_LSB_EXTRACT_BYTES - 3)
    p_16381 = tmp_path / "straddle_brace.png"
    p_16381.write_bytes(png_16381)
    bp_16381, _ = run_image_forensics(p_16381, mode="bit_plane", channel="R", bit_plane=0)
    assert bp_16381["digital_lsb_flags_scrubbed"] >= 1

    # 2. Stego: late flag at byte 20,000 in 512x512 single R-channel + gray mode preview check
    arr_r = np.full((512, 512, 3), 128, dtype=np.uint8)
    bits_late = np.unpackbits(np.frombuffer(b"CTF{late_single_channel_leak}", dtype=np.uint8))
    r_flat = arr_r[:, :, 0].reshape(-1)
    r_flat[20_000 * 8 : 20_000 * 8 + len(bits_late)] |= bits_late
    buf_r = io.BytesIO()
    Image.fromarray(arr_r, mode="RGB").save(buf_r, format="PNG")
    p_r512 = tmp_path / "r_late_512.png"
    p_r512.write_bytes(buf_r.getvalue())
    for ch_mode in ("R", "gray"):
        bp_late, _ = run_image_forensics(p_r512, mode="bit_plane", channel=ch_mode, bit_plane=0)
        assert bp_late["digital_lsb_flags_scrubbed"] >= 1
        raw_prev = base64.b64decode(bp_late["preview_data_url"].split(",", 1)[1])
        with Image.open(io.BytesIO(raw_prev)) as pi:
            assert b"CTF{" not in np.packbits((np.asarray(pi) & 1).reshape(-1)).tobytes()

    # 3. Stego: R-channel flag in 128x128 PNG IHDR repair
    arr_ihdr_r = np.full((128, 128, 3), 128, dtype=np.uint8)
    bits_ihdr_r = np.unpackbits(np.frombuffer(b"CTF{r_channel_in_ihdr_preview}", dtype=np.uint8))
    arr_ihdr_r[:, :, 0].reshape(-1)[: len(bits_ihdr_r)] |= bits_ihdr_r
    buf_ir = io.BytesIO()
    Image.fromarray(arr_ihdr_r, mode="RGB").save(buf_ir, format="PNG")
    corrupted_ir = bytearray(buf_ir.getvalue())
    struct.pack_into(">I", corrupted_ir, 16, 1)
    p_ir = tmp_path / "ihdr_r.png"
    p_ir.write_bytes(bytes(corrupted_ir))
    res_ir, _ = repair_png_ihdr_preview(p_ir)
    assert res_ir["repair_succeeded"] is True
    raw_ir_prev = base64.b64decode(res_ir["preview_data_url"].split(",", 1)[1])
    with Image.open(io.BytesIO(raw_ir_prev)) as pi_ir:
        pa_ir = np.asarray(pi_ir.convert("RGBA"), dtype=np.uint8)
        assert b"CTF{" not in np.packbits((pa_ir[:, :, 0].reshape(-1) & 1)).tobytes()

    # 4. _scrub_challenge_text: non-brace TOK regex straddling 65_536 with >2.5M and max_output_chars=None
    tok_rx_str = r"TOK:[A-Z0-9_]+"
    tok_comp = re.compile(tok_rx_str)
    big_tok = ("A" * 65_530) + "TOK:SECRET_LEAK_999 " + ("B" * 5000) + "\n" + ("C" * 2_450_000) + "\n"
    scrubbed_tok = _scrub_challenge_text(
        big_tok,
        custom_regex=tok_rx_str,
        compiled_rx=tok_comp,
        has_nonliteral_prebrace=True,
        max_output_chars=None,
    )
    assert "TOK:" not in scrubbed_tok
    assert "SECRET_LEAK_999" not in scrubbed_tok

    # 5. _sanitize_validation_errors & HTTP 422: >4096-char registered custom flag + shrinkage straddle
    cid_tok = "r104-val-custom"
    mem_cli, mem_csrf = member_client
    headers = {"X-CSRF-Token": mem_csrf}
    ch_res = mem_cli.post(
        "/api/v1/challenges",
        json={"title": "R104ValCh", "category": "misc", "flag_format_regex": r"ACME\{[A-Z0-9_]+\}"},
        headers=headers,
    )
    assert ch_res.status_code == 201
    ch_id = ch_res.json()["id"]
    register_custom_flag_regex(
        r"ACME\{[A-Z0-9_]+\}",
        challenge_id=cid_tok,
        owner_id="r104-owner",
        is_admin=True,
        enforce_limit=False,
    )
    try:
        long_flag = "ACME{" + ("HIDDEN_VAL_" * 420) + "}"
        shrunk_straddle = "Bearer " + ("X" * 3990) + " ACME{" + ("SECRET99_" * 12) + "}"
        cleaned_big = _sanitize_validation_errors(
            [
                {
                    "type": "value_error",
                    "loc": ["body", long_flag],
                    "msg": shrunk_straddle,
                    "ctx": {"pattern": long_flag},
                }
            ]
        )
        assert len(cleaned_big) == 1
        for val in (cleaned_big[0]["loc"][1], cleaned_big[0]["msg"], cleaned_big[0]["ctx"]["pattern"]):
            assert "HIDDEN_VAL" not in val
            assert "SECRET99" not in val
            assert "ACME{" not in val

        http_422 = mem_cli.put(
            f"/api/v1/challenges/{ch_id}/writeup",
            json={"content_markdown": "ok", long_flag: "extra"},
            headers=headers,
        )
        assert http_422.status_code == 422
        assert "HIDDEN_VAL" not in http_422.text
        assert "ACME{" not in http_422.text

        # Nested unclosed custom (colon-delimited body allows '{') + default prefix in >4096 tail after Bearer shrinkage
        cid_brace = "r104-val-nested"
        register_custom_flag_regex(
            r"TOK:[A-Z0-9_{]+",
            challenge_id=cid_brace,
            owner_id="r104-owner",
            is_admin=True,
            enforce_limit=False,
        )
        try:
            nested_unclosed = "Bearer " + ("X" * 3990) + " TOK:SECRET_PART1_CTF{PART2_" + ("Z" * 100) + "}"
            cleaned_nested = _sanitize_validation_errors(
                [{"type": "string_too_long", "loc": ["body", nested_unclosed], "msg": "bad"}]
            )
            assert "TOK:" not in cleaned_nested[0]["loc"][1]
            assert "SECRET_PART1" not in cleaned_nested[0]["loc"][1]
        finally:
            unregister_custom_flag_regex(cid_brace)

    finally:
        unregister_custom_flag_regex(cid_tok)
        unregister_custom_flag_regex(ch_id)

    # 6. Stego gray mode with even RGB bytes ([128,128,128]=0, [130,130,128]=1 -> mean LSB bypass check)
    even_bits = np.unpackbits(np.frombuffer(b"CTF{even_rgb_gray_mean_bypass}", dtype=np.uint8))
    arr_even = np.full((32, 32, 3), 128, dtype=np.uint8)
    flat_even = arr_even.reshape(-1, 3)
    for bi, bval in enumerate(even_bits):
        if bval:
            flat_even[bi, 0] = 130
            flat_even[bi, 1] = 130
    buf_even = io.BytesIO()
    Image.fromarray(arr_even, mode="RGB").save(buf_even, format="PNG")
    p_even = tmp_path / "even_gray_mean.png"
    p_even.write_bytes(buf_even.getvalue())
    bp_even, _ = run_image_forensics(p_even, mode="bit_plane", channel="gray", bit_plane=0)
    assert bp_even["digital_lsb_flags_scrubbed"] >= 1
    raw_even_prev = base64.b64decode(bp_even["preview_data_url"].split(",", 1)[1])
    with Image.open(io.BytesIO(raw_even_prev)) as pi_even:
        assert b"CTF{" not in np.packbits((np.asarray(pi_even) & 1).reshape(-1)).tobytes()
        assert b"even_rgb_gray_mean_bypass" not in np.packbits((np.asarray(pi_even) & 1).reshape(-1)).tobytes()
