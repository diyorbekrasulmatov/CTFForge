"""R2.1 security & correctness regression tests for Crypto Lab remediation (QA-G-01, QA-G-02, QA-G-03, QA-G-04, QA-G-06)."""

from __future__ import annotations

import base64
import codecs
from typing import Any

import pytest
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
from fastapi.testclient import TestClient

from engines.crypto.autosolve import run_autosolve
from engines.crypto.classical import run_classical_cipher
from engines.crypto.encodings import run_recipe
from engines.crypto.hash_id import analyze_hash_and_digests
from engines.crypto.modern_symmetric import run_symmetric_cipher
from engines.crypto.xor import break_repeating_key_xor, single_byte_xor_sweep


def _hdr(csrf: str) -> dict[str, str]:
    return {"X-CSRF-Token": csrf}


# ---------------------------------------------------------------------------
# QA-G-01: Unsupported cipher/mode & symmetric combinations rejected with 4xx
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("cipher", "bad_mode", "params"),
    [
        ("atbash", "bruteforce", {}),
        ("atbash", "break", {}),
        ("atbash", "bogus", {}),
        ("caesar", "break", {}),
        ("caesar", "invalid", {"shift": 3}),
        ("affine", "break", {}),
        ("vigenere", "bruteforce", {}),
        ("vigenere", "decode", {"key": "KEY"}),
        ("rail_fence", "break", {}),
        ("substitution", "bruteforce", {"key_alphabet": "ZYXWVUTSRQPONMLKJIHGFEDCBA"}),
        ("morse", "bruteforce", {}),
        ("morse", "break", {}),
        ("baconian", "bruteforce", {}),
        ("unknown_cipher", "decrypt", {}),
    ],
)
def test_r21_qa_g_01_unsupported_classical_cipher_mode_rejected(
    member_client: tuple[TestClient, str],
    cipher: str,
    bad_mode: str,
    params: dict[str, Any],
) -> None:
    cli, csrf = member_client
    with pytest.raises(ValueError):
        run_classical_cipher(cipher, bad_mode, "HELLO WORLD", params)

    resp = cli.post(
        "/api/v1/crypto/classical",
        json={"cipher": cipher, "mode": bad_mode, "text": "HELLO WORLD", "params": params},
        headers=_hdr(csrf),
    )
    assert resp.status_code in (400, 422), f"{cipher}/{bad_mode}: {resp.status_code} {resp.text}"


@pytest.mark.parametrize(
    ("algorithm", "mode", "operation", "padding"),
    [
        ("aes", "ctr", "bruteforce", "pkcs7"),
        ("aes", "stream", "decrypt", "pkcs7"),
        ("aes", "cbc", "decrypt", "ansi_x923"),
        ("chacha20", "ecb", "decrypt", "pkcs7"),
        ("chacha20", "cbc", "encrypt", "pkcs7"),
        ("chacha20", "stream", "inspect_ecb", "pkcs7"),
        ("chacha20", "stream", "bogus_op", "pkcs7"),
        ("des", "gcm", "decrypt", "pkcs7"),
        ("des", "ctr", "encrypt", "pkcs7"),
        ("blowfish", "cbc", "decrypt", "pkcs7"),
    ],
)
def test_r21_qa_g_01_unsupported_symmetric_combinations_rejected(
    member_client: tuple[TestClient, str],
    algorithm: str,
    mode: str,
    operation: str,
    padding: str,
) -> None:
    cli, csrf = member_client
    key_hex = "00112233445566778899aabbccddeeff" * (2 if algorithm == "chacha20" else 1)
    if algorithm == "des":
        key_hex = "0123456789abcdef"

    with pytest.raises(ValueError):
        run_symmetric_cipher(
            algorithm=algorithm,
            mode=mode,
            operation=operation,
            input_data="41" * 16,
            input_format="hex",
            key=key_hex,
            key_format="hex",
            iv_or_nonce="11" * (12 if algorithm == "chacha20" else 16),
            iv_format="hex",
            padding=padding,
        )

    resp = cli.post(
        "/api/v1/crypto/symmetric",
        json={
            "algorithm": algorithm,
            "mode": mode,
            "operation": operation,
            "input_data": "41" * 16,
            "input_format": "hex",
            "key": key_hex,
            "key_format": "hex",
            "iv_or_nonce": "11" * (12 if algorithm == "chacha20" else 16),
            "iv_format": "hex",
            "padding": padding,
        },
        headers=_hdr(csrf),
    )
    assert resp.status_code in (400, 422), f"{algorithm}/{mode}/{operation}: {resp.status_code}"


def test_r21_qa_g_01_valid_atbash_modes_preserved() -> None:
    for mode in ("transform", "encrypt", "decrypt"):
        res = run_classical_cipher("atbash", mode, "SVOOL", {})
        assert res["output"] == "HELLO"
        assert res["mode"] == "transform"


# ---------------------------------------------------------------------------
# QA-G-02: AutoSolve dedicated beam slots preserve lossless encoding chains
# ---------------------------------------------------------------------------


def test_r21_qa_g_02_autosolve_preserves_multi_stage_lossless_encoding_chains(
    member_client: tuple[TestClient, str],
) -> None:
    cli, csrf = member_client

    # Chain 1: Base64(Hex(Base32(flag))) — low English score at intermediate layers
    flag_1 = "FLAG{r21_lossless_b64_hex_b32}"
    stage_b32 = base64.b32encode(flag_1.encode("utf-8")).decode("ascii")
    stage_hex = stage_b32.encode("utf-8").hex()
    stage_b64 = base64.b64encode(stage_hex.encode("utf-8")).decode("ascii")

    res1 = run_autosolve(stage_b64, max_depth=4)
    assert res1["verified_recovery"] is True
    assert res1["states_expanded"] <= 24
    assert res1["states_explored"] <= 96
    assert any(
        c["verified_flag_match"]
        and flag_1 in c["matched_flags"]
        and c["steps"] == ["base64_decode", "hex_decode", "base32_decode"]
        for c in res1["candidates"]
    )

    # Chain 2 via API: Octal(Base64(Hex(flag)))
    flag_2 = "CTF{r21_octal_b64_hex_chain}"
    oct_in = " ".join(
        f"{b:03o}"
        for b in base64.b64encode(flag_2.encode("utf-8").hex().encode("utf-8")).decode("ascii").encode("utf-8")
    )
    api_resp = cli.post(
        "/api/v1/crypto/autosolve",
        json={"text": oct_in, "max_depth": 4},
        headers=_hdr(csrf),
    )
    assert api_resp.status_code == 200, api_resp.text
    api_data = api_resp.json()
    assert api_data["verified_recovery"] is True
    assert any(flag_2 in c["matched_flags"] for c in api_data["candidates"])

    # Chain 3: Decimal(Hex(Base32(flag)))
    flag_3 = "FLAG{r21_decimal_radix_beam}"
    dec_in = " ".join(str(b) for b in base64.b32encode(flag_3.encode("utf-8")).decode("ascii").encode("utf-8").hex().encode("utf-8"))
    res3 = run_autosolve(dec_in, max_depth=4)
    assert res3["verified_recovery"] is True
    assert any(flag_3 in c["matched_flags"] for c in res3["candidates"])


# ---------------------------------------------------------------------------
# QA-G-03: Explicit truncation metadata across Recipe & XOR previews
# ---------------------------------------------------------------------------


def test_r21_qa_g_03_recipe_and_xor_disclose_truncation_accurately() -> None:
    # 1. Recipe step preview truncated (>512 chars) vs full step cap (>65,536 chars)
    long_text = "A" * 600
    r_prev = run_recipe(long_text, ["rot13"])
    assert r_prev["success"] is True
    assert r_prev["output_truncated"] is False
    assert r_prev["output_length"] == 600
    assert r_prev["steps"][0]["preview_truncated"] is True
    assert r_prev["steps"][0]["output_truncated"] is False
    assert len(r_prev["steps"][0]["output_preview"]) == 512

    big_raw = "B" * 50_000  # base64_encode expands to ~66,668 chars > 65,536 cap
    r_cap = run_recipe(big_raw, ["base64_encode"])
    assert r_cap["success"] is True
    assert r_cap["output_truncated"] is True
    assert r_cap["output_length"] == 65_536
    assert r_cap["steps"][0]["output_truncated"] is True
    assert r_cap["steps"][0]["full_length"] > 65_536

    # 2. Single-byte XOR sweep >512 chars sets output_truncated=True; <=512 sets False
    long_pt = ("Long English plaintext segment repeated for truncation disclosure verification. " * 10)
    assert len(long_pt) > 600
    sb_ct = bytes(b ^ 0x37 for b in long_pt.encode("utf-8"))
    sweep_long = single_byte_xor_sweep(sb_ct, top_k=1)
    assert sweep_long[0]["output_truncated"] is True
    assert sweep_long[0]["output_length"] == len(long_pt)
    assert sweep_long[0]["preview_length"] == 512

    short_pt = b"Short English text under 512 chars."
    sweep_short = single_byte_xor_sweep(bytes(b ^ 0x37 for b in short_pt), top_k=1)
    assert sweep_short[0]["output_truncated"] is False
    assert sweep_short[0]["output_length"] == len(short_pt)

    # 3. Repeating-key XOR >2048 chars sets output_truncated=True
    rep_pt = ("Repeating XOR truncation test sentence in plain English text. " * 50)[:2600]
    rep_ct = bytes(b ^ ord("K3y"[i % 3]) for i, b in enumerate(rep_pt.encode("utf-8")))
    brk = break_repeating_key_xor(rep_ct, time_budget_seconds=5.0)
    assert brk["best"] is not None
    assert brk["best"]["output_truncated"] is True
    assert brk["best"]["preview_length"] == 2048
    assert brk["best"]["output_length"] == 2600


# ---------------------------------------------------------------------------
# QA-G-04: Strict regex-matched flag extraction past offset 512, zero prose
# ---------------------------------------------------------------------------


def test_r21_qa_g_04_flag_extraction_beyond_512_without_prose_across_solvers(
    admin_client: tuple[TestClient, str],
    member_client: tuple[TestClient, str],
) -> None:
    a_cli, a_csrf = admin_client
    m_cli, m_csrf = member_client

    ch_resp = a_cli.post(
        "/api/v1/challenges",
        json={
            "title": "R21 Custom Flag Extraction",
            "category": "crypto",
            "flag_format_regex": r"R21TOK-[A-Z0-9]{8}-END",
        },
        headers=_hdr(a_csrf),
    )
    assert ch_resp.status_code == 201
    ch_id = ch_resp.json()["id"]

    # Member cannot probe admin's challenge regex via non-AutoSolve endpoints
    forbidden = m_cli.post(
        "/api/v1/crypto/classical",
        json={"cipher": "caesar", "mode": "decrypt", "text": "abc", "params": {"shift": 13}, "challenge_id": ch_id},
        headers=_hdr(m_csrf),
    )
    assert forbidden.status_code == 403

    preamble = ("Natural English prose preamble prior to recovered secret token at large offset. " * 9)
    assert len(preamble) > 650
    def_flag = "CTF{r21_beyond_512_offset_flag}"
    custom_flag = "R21TOK-A1B2C3D4-END"
    full_plain = f"{preamble} primary {def_flag} secondary {custom_flag} trailing prose."

    # 1. Classical ROT13 API extracts exact tokens past 512 chars with zero prose
    rot_ct = codecs.encode(full_plain, "rot_13")
    r_cls = a_cli.post(
        "/api/v1/crypto/classical",
        json={
            "cipher": "caesar",
            "mode": "decrypt",
            "text": rot_ct,
            "params": {"shift": 13},
            "challenge_id": ch_id,
        },
        headers=_hdr(a_csrf),
    )
    assert r_cls.status_code == 200
    cls_flags = r_cls.json()["matched_flags"]
    assert def_flag in cls_flags
    assert custom_flag in cls_flags
    assert all("preamble" not in f and "trailing prose" not in f for f in cls_flags)

    # 2. Recipe Base64 decode API extracts exact tokens past 512 chars
    r_rec = a_cli.post(
        "/api/v1/crypto/recipe",
        json={
            "text": base64.b64encode(full_plain.encode("utf-8")).decode("ascii"),
            "steps": ["base64_decode"],
            "challenge_id": ch_id,
        },
        headers=_hdr(a_csrf),
    )
    assert r_rec.status_code == 200
    rec_flags = r_rec.json()["matched_flags"]
    assert def_flag in rec_flags and custom_flag in rec_flags

    # 3. XOR single-byte bruteforce API scans full bounded output past 512 preview cutoff
    sb_hex = bytes(b ^ 0x42 for b in full_plain.encode("utf-8")).hex()
    r_xor = a_cli.post(
        "/api/v1/crypto/xor",
        json={
            "mode": "single_byte_bruteforce",
            "input_data": sb_hex,
            "input_format": "hex",
            "challenge_id": ch_id,
        },
        headers=_hdr(a_csrf),
    )
    assert r_xor.status_code == 200
    xor_data = r_xor.json()
    assert xor_data["output_truncated"] is True
    assert len(xor_data["best"]["output_preview"]) == 512
    assert def_flag not in xor_data["best"]["output_preview"]
    assert def_flag in xor_data["best"]["matched_flags"]
    assert custom_flag in xor_data["best"]["matched_flags"]

    # 4. AES-CBC decrypt API extracts exact tokens past 512 chars
    key = bytes.fromhex("00112233445566778899aabbccddeeff")
    iv = bytes.fromhex("112233445566778899aabbccddeeff00")
    aes_ct = AES.new(key, AES.MODE_CBC, iv=iv).encrypt(pad(full_plain.encode("utf-8"), 16))
    r_sym = a_cli.post(
        "/api/v1/crypto/symmetric",
        json={
            "algorithm": "aes",
            "mode": "cbc",
            "operation": "decrypt",
            "input_data": aes_ct.hex(),
            "input_format": "hex",
            "key": key.hex(),
            "key_format": "hex",
            "iv_or_nonce": iv.hex(),
            "iv_format": "hex",
            "challenge_id": ch_id,
        },
        headers=_hdr(a_csrf),
    )
    assert r_sym.status_code == 200
    assert def_flag in r_sym.json()["matched_flags"]
    assert custom_flag in r_sym.json()["matched_flags"]

    # Plain prose without flags must return matched_flags=[]
    r_plain = a_cli.post(
        "/api/v1/crypto/recipe",
        json={"text": base64.b64encode(b"Just ordinary text without any flag.").decode("ascii"), "steps": ["base64_decode"]},
        headers=_hdr(a_csrf),
    )
    assert r_plain.status_code == 200
    assert r_plain.json()["matched_flags"] == []


# ---------------------------------------------------------------------------
# QA-G-06: Hash & Recipe schema validation & aligned response fields
# ---------------------------------------------------------------------------


def test_r21_qa_g_06_hash_and_recipe_schema_alignment(
    member_client: tuple[TestClient, str],
) -> None:
    cli, csrf = member_client

    # Invalid hash modes rejected at both engine and API boundary
    with pytest.raises(ValueError):
        analyze_hash_and_digests("abc", mode="crack")
    with pytest.raises(ValueError):
        analyze_hash_and_digests("", mode="both")

    for bad_mode in ("crack", "invalid", ""):
        h_bad = cli.post(
            "/api/v1/crypto/hash",
            json={"text": "hello", "mode": bad_mode},
            headers=_hdr(csrf),
        )
        assert h_bad.status_code in (400, 422)

    # Empty recipe text, empty steps, or unknown recipe operation rejected
    assert (
        cli.post(
            "/api/v1/crypto/recipe",
            json={"text": "", "steps": ["rot13"]},
            headers=_hdr(csrf),
        ).status_code
        in (400, 422)
    )
    assert (
        cli.post(
            "/api/v1/crypto/recipe",
            json={"text": "hello", "steps": []},
            headers=_hdr(csrf),
        ).status_code
        in (400, 422)
    )
    assert (
        cli.post(
            "/api/v1/crypto/recipe",
            json={"text": "hello", "steps": ["unknown_op"]},
            headers=_hdr(csrf),
        ).status_code
        == 400
    )

    # Valid hash and recipe share consistent schema metadata (input_length, explanation, limitations)
    h_ok = cli.post("/api/v1/crypto/hash", json={"text": "ctfforge", "mode": "both"}, headers=_hdr(csrf))
    r_ok = cli.post("/api/v1/crypto/recipe", json={"text": "ctfforge", "steps": ["hex_encode"]}, headers=_hdr(csrf))
    assert h_ok.status_code == 200 and r_ok.status_code == 200
    h_json = h_ok.json()
    r_json = r_ok.json()
    assert h_json["input_length"] == len("ctfforge")
    assert r_json["input_length"] == len("ctfforge")
    assert r_json["initial_length"] == len("ctfforge")
    assert r_json["output_length"] == len("ctfforge") * 2
    assert r_json["output_truncated"] is False
    assert h_json["explanation"] and h_json["limitations"]
    assert r_json["explanation"] and r_json["limitations"]
