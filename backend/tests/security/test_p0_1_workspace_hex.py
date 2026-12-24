"""P0-1 regression tests: Workspace hex flag redaction, boundary lookaround, RBAC, bounds, no-store, and UI state."""

from __future__ import annotations

from pathlib import Path
from typing import Any
import uuid

from fastapi.testclient import TestClient


def _assert_secret_absent(container: str | bytes, secret: str | bytes, context: str) -> None:
    """Assert secret is absent without echoing plaintext test flag tokens into pytest failure logs."""
    if isinstance(container, bytes):
        needle_b = secret.encode("utf-8") if isinstance(secret, str) else secret
        present = needle_b in container
    else:
        needle_s = secret.decode("utf-8", errors="replace") if isinstance(secret, bytes) else secret
        present = needle_s in container
    if present:
        raise AssertionError(f"Unredacted flag material leaked in {context}")


def _reconstruct_slice_bytes(hex_payload: dict[str, Any]) -> tuple[bytes, str]:
    raw_rows: list[bytes] = []
    ascii_rows: list[str] = []
    for line in hex_payload["lines"]:
        hex_str = str(line["hex"]).strip()
        raw_rows.append(bytes.fromhex(hex_str) if hex_str else b"")
        ascii_rows.append(str(line["ascii"]))
    return b"".join(raw_rows), "".join(ascii_rows)


def _create_challenge_with_file(
    cli: TestClient,
    csrf: str,
    *,
    title: str,
    content: bytes,
    filename: str = "artifact.bin",
    flag_format_regex: str | None = None,
) -> tuple[str, str]:
    body: dict[str, Any] = {"title": title, "category": "forensics"}
    if flag_format_regex is not None:
        body["flag_format_regex"] = flag_format_regex
    ch_resp = cli.post("/api/v1/challenges", json=body, headers={"X-CSRF-Token": csrf})
    assert ch_resp.status_code == 201
    ch_id = str(ch_resp.json()["id"])

    up_resp = cli.post(
        f"/api/v1/challenges/{ch_id}/files",
        files={"file": (filename, content, "application/octet-stream")},
        headers={"X-CSRF-Token": csrf},
    )
    assert up_resp.status_code == 201
    return ch_id, str(up_resp.json()["id"])


def test_p0_1_default_and_custom_flag_redaction_in_hex_and_ascii(
    member_client: tuple[TestClient, str],
) -> None:
    """Covers P0-1 items 1, 2, 6, and 11: default + custom regex redaction across hex, ASCII, and UTF-16."""
    cli, csrf = member_client

    default_secret = "alpha_default_hex_secret_901"
    utf16_secret = "utf16_wide_hex_secret_902"
    custom_secret = "VAULT-778899AABBCC-END"
    default_flag = f"CTF{{{default_secret}}}".encode("ascii")
    utf16_flag = f"FLAG{{{utf16_secret}}}".encode("utf-16-le")
    custom_flag = custom_secret.encode("ascii")

    payload = (
        b"HEADER_0000_____"
        + default_flag
        + b"___MID_MARKER___"
        + custom_flag
        + b"___WIDE___"
        + utf16_flag
        + b"___TRAILER_END"
    )
    ch_id, file_id = _create_challenge_with_file(
        cli,
        csrf,
        title="P01DefaultAndCustom",
        content=payload,
        flag_format_regex=r"VAULT-[0-9A-F]{12}-END",
    )

    resp = cli.get(f"/api/v1/challenges/{ch_id}/files/{file_id}/hex?offset=0&limit=512")
    assert resp.status_code == 200
    assert resp.headers.get("Cache-Control") == "no-store"

    data = resp.json()
    assert data["offset"] == 0
    assert data["limit"] == 512
    assert data["total_size"] == len(payload)
    assert data["bytes_returned"] == len(payload)
    assert data["redacted"] is True
    assert data["redacted_spans_count"] == 3
    # Ensure no alternate field (e.g. raw candidates) leaks plaintext
    assert set(data.keys()) == {
        "offset",
        "limit",
        "total_size",
        "bytes_returned",
        "redacted",
        "redacted_spans_count",
        "lines",
    }

    raw_bytes, ascii_text = _reconstruct_slice_bytes(data)
    assert len(raw_bytes) == len(payload)
    for secret_tok in (default_secret, utf16_secret, "778899AABBCC", "CTF{", "VAULT-"):
        _assert_secret_absent(raw_bytes, secret_tok, "decoded hex bytes")
        _assert_secret_absent(ascii_text, secret_tok, "ASCII column")
        _assert_secret_absent(resp.text, secret_tok, "raw JSON response")

    # Verify redacted byte spans are replaced with '*' (0x2a) while surrounding markers remain intact
    def_start = payload.index(default_flag)
    cust_start = payload.index(custom_flag)
    u16_start = payload.index(utf16_flag)
    assert raw_bytes[def_start : def_start + len(default_flag)] == b"*" * len(default_flag)
    assert raw_bytes[cust_start : cust_start + len(custom_flag)] == b"*" * len(custom_flag)
    assert raw_bytes[u16_start : u16_start + len(utf16_flag)] == b"*" * len(utf16_flag)
    assert ascii_text[def_start : def_start + len(default_flag)] == "*" * len(default_flag)
    assert b"HEADER_0000_____" in raw_bytes
    assert b"___MID_MARKER___" in raw_bytes
    assert b"___TRAILER_END" in raw_bytes


def test_p0_1_slice_boundary_spanning_start_end_straddle_and_sliding_offsets(
    member_client: tuple[TestClient, str],
) -> None:
    """Covers P0-1 items 3, 4, and 5: flags spanning slice start, slice end, full 64B straddle, and sliding offsets."""
    cli, csrf = member_client

    sec_end = "boundary_end_split_secret_4411"
    sec_start = "boundary_start_split_secret_5522"
    sec_straddle = "long_straddle_" + ("x9" * 35) + "_tail"
    sec_custom = "OMEGA-" + ("7F" * 12) + "-FIN"

    flag_end = f"CTF{{{sec_end}}}".encode("ascii")        # 35 bytes
    flag_start = f"HTB{{{sec_start}}}".encode("ascii")    # 37 bytes
    flag_straddle = f"FLAG{{{sec_straddle}}}".encode("ascii")  # 96 bytes (> 64B minimum slice!)
    flag_custom = sec_custom.encode("ascii")              # 34 bytes

    # Layout carefully so:
    # - flag_end starts at offset 48 and ends at 83 (crosses end of [0, 64) AND start of [64, 128)!)
    # - flag_start starts at offset 180 and ends at 217 (crosses start of [192, 256))
    # - flag_straddle starts at offset 300 and ends at 396 (completely straddles [310, 374) on BOTH sides!)
    # - flag_custom starts at offset 490 and ends at 524 (crosses end of [448, 512) AND start of [500, 564)!)
    buf = bytearray(b"." * 640)
    buf[48 : 48 + len(flag_end)] = flag_end
    buf[180 : 180 + len(flag_start)] = flag_start
    buf[300 : 300 + len(flag_straddle)] = flag_straddle
    buf[490 : 490 + len(flag_custom)] = flag_custom
    payload = bytes(buf)

    ch_id, file_id = _create_challenge_with_file(
        cli,
        csrf,
        title="P01BoundarySplits",
        content=payload,
        flag_format_regex=r"OMEGA-[0-9A-F]{24}-FIN",
    )

    # (a) Flag spanning END of [0, 64): bytes 48..64 inside slice must be '*'
    r_end = cli.get(f"/api/v1/challenges/{ch_id}/files/{file_id}/hex?offset=0&limit=64")
    assert r_end.status_code == 200
    d_end = r_end.json()
    b_end, a_end = _reconstruct_slice_bytes(d_end)
    assert d_end["redacted"] is True
    assert d_end["redacted_spans_count"] == 1
    assert b_end[:48] == b"." * 48
    assert b_end[48:64] == b"*" * 16
    assert a_end[48:64] == "*" * 16
    _assert_secret_absent(r_end.text, "boundary_end", "slice-end split")

    # (b) Flag spanning BEGINNING of [64, 128): bytes 64..83 at start of slice must be '*'
    r_beg = cli.get(f"/api/v1/challenges/{ch_id}/files/{file_id}/hex?offset=64&limit=64")
    assert r_beg.status_code == 200
    d_beg = r_beg.json()
    b_beg, a_beg = _reconstruct_slice_bytes(d_beg)
    assert d_beg["offset"] == 64
    assert d_beg["lines"][0]["offset"] == 64
    assert d_beg["lines"][0]["offset_hex"] == "0x00000040"
    assert d_beg["redacted"] is True
    assert d_beg["redacted_spans_count"] == 1
    assert b_beg[:19] == b"*" * 19
    assert b_beg[19:] == b"." * (64 - 19)
    assert a_beg[:19] == "*" * 19
    _assert_secret_absent(r_beg.text, "split_secret_4411", "slice-beginning split")

    # (c) Unaligned nonzero offset starting mid-flag [195, 259)
    r_mid = cli.get(f"/api/v1/challenges/{ch_id}/files/{file_id}/hex?offset=195&limit=64")
    assert r_mid.status_code == 200
    d_mid = r_mid.json()
    b_mid, _ = _reconstruct_slice_bytes(d_mid)
    assert d_mid["lines"][0]["offset"] == 195
    assert d_mid["lines"][0]["offset_hex"] == "0x000000c3"
    assert d_mid["redacted"] is True
    assert b_mid[:22] == b"*" * 22
    _assert_secret_absent(r_mid.text, "5522", "unaligned mid-flag offset")

    # (d) 64-byte slice [310, 374) strictly INSIDE 96-byte flag_straddle (neither 'FLAG{' nor '}' in slice!)
    r_strad = cli.get(f"/api/v1/challenges/{ch_id}/files/{file_id}/hex?offset=310&limit=64")
    assert r_strad.status_code == 200
    d_strad = r_strad.json()
    b_strad, a_strad = _reconstruct_slice_bytes(d_strad)
    assert d_strad["redacted"] is True
    assert d_strad["redacted_spans_count"] == 1
    assert b_strad == b"*" * 64
    assert a_strad == "*" * 64
    _assert_secret_absent(r_strad.text, "x9x9", "interior straddled slice")

    # (e) Custom regex flag split across end of [448, 512) and beginning of [500, 564)
    for probe_off in (448, 491, 500, 520):
        rp = cli.get(f"/api/v1/challenges/{ch_id}/files/{file_id}/hex?offset={probe_off}&limit=64")
        assert rp.status_code == 200
        assert rp.json()["redacted"] is True
        _assert_secret_absent(rp.text, "7F7F", f"custom boundary probe offset={probe_off}")
        _assert_secret_absent(rp.text, "OMEGA-", f"custom prefix probe offset={probe_off}")


def test_p0_1_multiple_flags_and_offset_preservation(
    member_client: tuple[TestClient, str],
) -> None:
    """Covers P0-1 items 7 and 8: multiple flags in one file, unredacted middle window, and exact offset preservation."""
    cli, csrf = member_client

    f1 = b"CTF{multi_first_token_1001}"
    f2 = b"picoCTF{multi_second_token_2002}"
    f3 = b"CUST_9988776655_OK"

    # Build a 1,024-byte artifact with exact sentinel offsets before, between, and after flags
    blob = bytearray(b"A" * 1024)
    s0 = (16, b"SENTINEL_ZERO!")
    p_f1 = (40, f1)
    s1 = (80, b"SENTINEL_ONE!!")
    p_f2 = (104, f2)
    s2 = (520, b"CLEAN_WINDOW_OK")
    p_f3 = (820, f3)
    s3 = (860, b"SENTINEL_FINAL!")

    for pos, chunk in (s0, p_f1, s1, p_f2, s2, p_f3, s3):
        blob[pos : pos + len(chunk)] = chunk
    raw_data = bytes(blob)

    ch_id, file_id = _create_challenge_with_file(
        cli,
        csrf,
        title="P01MultiAndOffsets",
        content=raw_data,
        flag_format_regex=r"CUST_[0-9]{10}_OK",
    )

    # Window 1 [0, 256): contains f1 and f2 -> redacted_spans_count == 2, sentinels stay at exact offsets!
    w1 = cli.get(f"/api/v1/challenges/{ch_id}/files/{file_id}/hex?offset=0&limit=256").json()
    b1, _ = _reconstruct_slice_bytes(w1)
    assert w1["redacted"] is True
    assert w1["redacted_spans_count"] == 2
    assert b1[16 : 16 + len(s0[1])] == s0[1]
    assert b1[80 : 80 + len(s1[1])] == s1[1]
    assert w1["lines"][1]["offset"] == 16 and w1["lines"][1]["ascii"].startswith("SENTINEL_ZERO!")
    assert w1["lines"][5]["offset"] == 80 and w1["lines"][5]["ascii"].startswith("SENTINEL_ONE!!")

    # Window 2 [512, 768): clean region -> redacted is False, redacted_spans_count == 0
    w2 = cli.get(f"/api/v1/challenges/{ch_id}/files/{file_id}/hex?offset=512&limit=256").json()
    b2, _ = _reconstruct_slice_bytes(w2)
    assert w2["redacted"] is False
    assert w2["redacted_spans_count"] == 0
    assert b2[8 : 8 + len(s2[1])] == s2[1]

    # Window 3 [768, 1024): contains f3 -> redacted_spans_count == 1, SENTINEL_FINAL! stays at offset 860
    w3 = cli.get(f"/api/v1/challenges/{ch_id}/files/{file_id}/hex?offset=768&limit=256").json()
    b3, _ = _reconstruct_slice_bytes(w3)
    assert w3["redacted"] is True
    assert w3["redacted_spans_count"] == 1
    rel_s3 = 860 - 768
    assert b3[rel_s3 : rel_s3 + len(s3[1])] == s3[1]
    for tok in ("1001", "2002", "9988776655"):
        _assert_secret_absent(b1 + b2 + b3, tok, "paginated windows")


def test_p0_1_rbac_boundaries_and_nostore_headers(
    app: Any,
    admin_client: tuple[TestClient, str],
    member_client: tuple[TestClient, str],
) -> None:
    """Covers P0-1 items 9, 10, and 11: auth, RBAC, IDOR, offset/limit boundaries, and Cache-Control: no-store."""
    adm_cli, adm_csrf = admin_client
    mem_cli, mem_csrf = member_client

    adm_ch, adm_fid = _create_challenge_with_file(
        adm_cli,
        adm_csrf,
        title="AdminPrivateHex",
        content=b"ADMIN_DATA_CTF{admin_only_hex_flag_777}_TAIL",
    )
    mem_ch, mem_fid = _create_challenge_with_file(
        mem_cli,
        mem_csrf,
        title="MemberOwnHex",
        content=b"0123456789ABCDEFGHIJKLM",  # 23 bytes (< 64B minimum limit)
    )

    # 1. Unauthenticated access -> 401 + no-store
    with TestClient(app) as anon_cli:
        r_anon = anon_cli.get(f"/api/v1/challenges/{mem_ch}/files/{mem_fid}/hex")
        assert r_anon.status_code == 401
        assert r_anon.headers.get("Cache-Control") == "no-store"

    # 2. Cross-user member access to admin's challenge -> 403 + no-store
    r_forbid = mem_cli.get(f"/api/v1/challenges/{adm_ch}/files/{adm_fid}/hex")
    assert r_forbid.status_code == 403
    assert r_forbid.headers.get("Cache-Control") == "no-store"

    # 3. Cross-challenge file IDOR (member's challenge + admin's file_id) -> 404 + no-store
    r_idor = mem_cli.get(f"/api/v1/challenges/{mem_ch}/files/{adm_fid}/hex")
    assert r_idor.status_code == 404
    assert r_idor.headers.get("Cache-Control") == "no-store"

    # 4. Nonexistent challenge / file -> 404 + no-store
    missing_id = str(uuid.uuid4())
    r_no_ch = mem_cli.get(f"/api/v1/challenges/{missing_id}/files/{mem_fid}/hex")
    assert r_no_ch.status_code == 404
    assert r_no_ch.headers.get("Cache-Control") == "no-store"

    # 5. Admin reading member challenge -> 200 + no-store (admin RBAC preserved); admin's own flag still redacted
    r_adm_read = adm_cli.get(f"/api/v1/challenges/{adm_ch}/files/{adm_fid}/hex")
    assert r_adm_read.status_code == 200
    assert r_adm_read.headers.get("Cache-Control") == "no-store"
    _assert_secret_absent(r_adm_read.text, "admin_only_hex_flag_777", "admin hex view")

    # 6. File-size and offset/limit boundary behavior + 422 no-store
    r_small = mem_cli.get(f"/api/v1/challenges/{mem_ch}/files/{mem_fid}/hex?offset=0&limit=64")
    assert r_small.status_code == 200
    assert r_small.headers.get("Cache-Control") == "no-store"
    d_small = r_small.json()
    assert d_small["total_size"] == 23
    assert d_small["bytes_returned"] == 23
    assert len(d_small["lines"]) == 2
    assert len(d_small["lines"][1]["ascii"]) == 7

    # Offset at or past EOF returns empty lines cleanly without error
    for eof_off in (23, 500):
        r_eof = mem_cli.get(
            f"/api/v1/challenges/{mem_ch}/files/{mem_fid}/hex?offset={eof_off}&limit=64"
        )
        assert r_eof.status_code == 200
        assert r_eof.headers.get("Cache-Control") == "no-store"
        d_eof = r_eof.json()
        assert d_eof["total_size"] == 23
        assert d_eof["bytes_returned"] == 0
        assert d_eof["lines"] == []
        assert d_eof["redacted"] is False

    # Out-of-range query params -> 422 + no-store
    for bad_qs in ("offset=-1&limit=64", "offset=52428801&limit=64", "offset=0&limit=63", "offset=0&limit=4097"):
        r_bad = mem_cli.get(f"/api/v1/challenges/{mem_ch}/files/{mem_fid}/hex?{bad_qs}")
        assert r_bad.status_code == 422
        assert r_bad.headers.get("Cache-Control") == "no-store"


def test_p0_1_frontend_pagination_and_challenge_isolation_wiring() -> None:
    """Verify ChallengeWorkspaceView, client.ts, and workspaceHexState enforce P0-1 UI & isolation invariants."""
    repo_root = Path(__file__).resolve().parents[3]
    view_src = (
        repo_root / "frontend" / "src" / "features" / "challenges" / "ChallengeWorkspaceView.tsx"
    ).read_text(encoding="utf-8")
    state_src = (
        repo_root / "frontend" / "src" / "features" / "challenges" / "workspaceHexState.ts"
    ).read_text(encoding="utf-8")
    types_src = (repo_root / "frontend" / "src" / "types" / "api.ts").read_text(encoding="utf-8")

    # Hardcoded 512-byte unpaginated call must be gone
    assert "getFileHex(challengeId, selectedFileId, 0, 512)" not in view_src
    assert "prev || wu.writeup" not in view_src

    # Pagination controls, jump form, redaction notice, alignment padding, and scoped challenge reset must be wired
    for expected in (
        "WorkspaceAsyncTracker",
        "applyChallengeResetSnapshot",
        "unwrapScopedArtifactData",
        "unwrapScopedChallengeData",
        "computeHexPaginationState",
        "handleHexJumpSubmit",
        "padHexBytesColumn",
        "Flag Redaction Active:",
        "hexPagination.canPrev",
        "hexPagination.canNext",
    ):
        assert expected in view_src, f"Missing {expected} in ChallengeWorkspaceView.tsx"

    assert "redacted: boolean;" in types_src
    assert "redacted_spans_count: number;" in types_src
    assert "beginHexRequest" in state_src
    assert "setActiveChallenge" in state_src
