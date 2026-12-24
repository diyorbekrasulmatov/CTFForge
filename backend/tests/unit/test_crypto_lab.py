"""Unit and API tests for Milestone 1 — Phase 6a Crypto Lab."""

from __future__ import annotations

import base64
import hashlib
import math
import zlib
import uuid

from Crypto.Util.number import getPrime
from fastapi.testclient import TestClient

from engines.crypto import (
    DES_OBSOLETE_WARNING,
    analyze_frequency,
    analyze_hash_and_digests,
    run_autosolve,
    run_classical_cipher,
    run_recipe,
    run_rsa_toolkit,
    run_symmetric_cipher,
    run_xor_analysis,
    simulate_cbc_padding_oracle,
)


def _csrf_headers(csrf: str) -> dict[str, str]:
    return {"X-CSRF-Token": csrf}


def test_encodings_and_multi_step_recipe_roundtrip() -> None:
    secret = "FLAG{recipe_chain_ok_6a}"
    encoded = run_recipe(
        secret,
        ["rot13", "zlib_base64_encode", "hex_encode", "base64_encode"],
    )
    assert encoded["success"] is True

    decoded = run_recipe(
        encoded["final_output"],
        ["base64_decode", "hex_decode", "zlib_base64_decode", "rot13"],
    )
    assert decoded["success"] is True
    assert decoded["final_output"] == secret
    assert len(decoded["steps"]) == 4


def test_frequency_and_classical_ciphers() -> None:
    english = (
        "In classical cryptanalysis, natural English prose exhibits a strong Index of Coincidence near "
        "zero point zero six seven because high frequency letters such as E, T, A, O, I, and N appear "
        "far more often than rare letters across everyday sentences and technical security documentation."
    )
    freq = analyze_frequency(english)
    assert freq["index_of_coincidence"] > 0.055
    assert freq["printable_score"] > 70.0

    # Caesar bruteforce
    caesar_ct = run_classical_cipher("caesar", "encrypt", english, {"shift": 11})["output"]
    caesar_bf = run_classical_cipher("caesar", "bruteforce", caesar_ct, {})
    assert caesar_bf["output"] == english

    # Affine encrypt + bruteforce
    affine_ct = run_classical_cipher("affine", "encrypt", english, {"a": 7, "b": 15})["output"]
    affine_bf = run_classical_cipher("affine", "bruteforce", affine_ct, {})
    assert affine_bf["output"] == english

    # Vigenere break
    vig_ct = run_classical_cipher("vigenere", "encrypt", english, {"key": "FORGE"})["output"]
    vig_brk = run_classical_cipher("vigenere", "break", vig_ct, {"key_length": 5})
    assert vig_brk["recovered_key"] == "FORGE"
    assert vig_brk["output"] == english

    # Rail Fence
    rf_ct = run_classical_cipher("rail_fence", "encrypt", "WEAREDISCOVEREDFLEEATONCE", {"rails": 4})["output"]
    rf_pt = run_classical_cipher("rail_fence", "decrypt", rf_ct, {"rails": 4})["output"]
    assert rf_pt == "WEAREDISCOVEREDFLEEATONCE"

    # Morse & Baconian
    morse_enc = run_classical_cipher("morse", "encrypt", "CTF FORGE", {})["output"]
    assert run_classical_cipher("morse", "decrypt", morse_enc, {})["output"] == "CTF FORGE"
    bacon_enc = run_classical_cipher("baconian", "encrypt", "HELLO", {})["output"]
    assert run_classical_cipher("baconian", "decrypt", bacon_enc, {})["output"] == "HELLO"


def test_xor_single_byte_repeating_key_and_crib_drag() -> None:
    plaintext = (
        "Repeating key XOR analysis works cleanly when enough English plaintext bytes are present "
        "for Hamming distance key length estimation and single-byte frequency scoring."
    )
    ct_hex = run_xor_analysis(
        "encrypt",
        {"input_data": plaintext, "input_format": "utf8", "key": "K3y", "key_format": "utf8"},
    )["output_hex"]

    broken = run_xor_analysis(
        "repeating_key_break",
        {"input_data": ct_hex, "input_format": "hex"},
    )
    assert broken["best"]["key_utf8"] == "K3y"
    assert broken["best"]["output_preview"].startswith("Repeating key XOR")

    # Crib drag across single-key XOR
    sb_hex = bytes(b ^ 0x42 for b in b"prefix_flag{crib_hit}_suffix").hex()
    crib_res = run_xor_analysis(
        "crib_drag",
        {"input_data": sb_hex, "input_format": "hex", "crib": "flag{"},
    )
    assert any(m["offset"] == 7 and m["recovered_text"] == "BBBBB" for m in crib_res["matches"])


def test_modern_symmetric_and_des_obsolete_warning() -> None:
    key_16 = "00112233445566778899aabbccddeeff"
    nonce_12 = "aabbccddeeff001122334455"

    # AES-GCM roundtrip
    enc = run_symmetric_cipher(
        algorithm="aes",
        mode="gcm",
        operation="encrypt",
        input_data="confidential crypto lab payload",
        input_format="utf8",
        key=key_16,
        key_format="hex",
        iv_or_nonce=nonce_12,
        iv_format="hex",
        aad="ctfforge",
    )
    assert enc["obsolete_algorithm"] is False
    dec = run_symmetric_cipher(
        algorithm="aes",
        mode="gcm",
        operation="decrypt",
        input_data=enc["output_hex"],
        input_format="hex",
        key=key_16,
        key_format="hex",
        iv_or_nonce=nonce_12,
        iv_format="hex",
        aad="ctfforge",
        tag=enc["tag_hex"],
    )
    assert dec["output_utf8"] == "confidential crypto lab payload"

    # ECB repeated block detector
    ecb_ct = run_symmetric_cipher(
        algorithm="aes",
        mode="ecb",
        operation="encrypt",
        input_data="AAAAAAAAAAAAAAAA" * 3,
        input_format="utf8",
        key=key_16,
        key_format="hex",
    )
    assert ecb_ct["ecb_analysis"]["ecb_detected"] is True

    # ChaCha20 roundtrip
    key_32 = key_16 * 2
    chacha_enc = run_symmetric_cipher(
        algorithm="chacha20",
        mode="stream",
        operation="encrypt",
        input_data="stream cipher ok",
        input_format="utf8",
        key=key_32,
        key_format="hex",
        iv_or_nonce=nonce_12,
        iv_format="hex",
    )
    chacha_dec = run_symmetric_cipher(
        algorithm="chacha20",
        mode="stream",
        operation="decrypt",
        input_data=chacha_enc["output_hex"],
        input_format="hex",
        key=key_32,
        key_format="hex",
        iv_or_nonce=nonce_12,
        iv_format="hex",
    )
    assert chacha_dec["output_utf8"] == "stream cipher ok"

    # DES explicitly marked obsolete
    des_enc = run_symmetric_cipher(
        algorithm="des",
        mode="cbc",
        operation="encrypt",
        input_data="legacy",
        input_format="utf8",
        key="0123456789abcdef",
        key_format="hex",
        iv_or_nonce="fedcba9876543210",
        iv_format="hex",
    )
    assert des_enc["obsolete_algorithm"] is True
    assert DES_OBSOLETE_WARNING in des_enc["warnings"]
    assert "obsolete" in des_enc["limitations"].lower()


def test_rsa_attacks_suite() -> None:
    msg = b"FLAG{rsa_ok}"
    m_int = int.from_bytes(msg, "big")

    # 1. Small-e root attack (m^3 < n using 256-bit primes -> 512-bit n1)
    p1 = getPrime(256)
    q1 = getPrime(256)
    while q1 == p1:
        q1 = getPrime(256)
    n1 = p1 * q1
    c_small_e = pow(m_int, 3, n1)
    assert m_int**3 < n1
    res_small = run_rsa_toolkit("small_e_root", {"n": str(n1), "e": "3", "c": str(c_small_e)})
    assert res_small["succeeded"] is True
    assert res_small["m_utf8"] == "FLAG{rsa_ok}"

    # 2. Fermat factorization on close primes
    pf = 1000000007
    qf = 1000000411
    nf = pf * qf
    cf = pow(123456789, 65537, nf)
    res_fermat = run_rsa_toolkit("fermat", {"n": str(nf), "e": "65537", "c": str(cf)})
    assert res_fermat["succeeded"] is True
    assert int(res_fermat["p"]) * int(res_fermat["q"]) == nf
    assert res_fermat["m_int"] == "123456789"

    # 3. Wiener's attack (small d) with genuine primes
    pw = getPrime(128)
    qw = getPrime(128)
    while qw == pw:
        qw = getPrime(128)
    nw = pw * qw
    phi_w = (pw - 1) * (qw - 1)
    dw = 123457  # << (1/3) * n^(1/4)
    while math.gcd(dw, phi_w) != 1:
        dw += 2
    ew = pow(dw, -1, phi_w)
    cw = pow(m_int, ew, nw)
    res_wiener = run_rsa_toolkit("wiener", {"n": str(nw), "e": str(ew), "c": str(cw)})
    assert res_wiener["succeeded"] is True
    assert res_wiener["d"] == str(dw)
    assert res_wiener["m_utf8"] == "FLAG{rsa_ok}"

    # 4. Common modulus attack
    c_a = pow(m_int, 17, n1)
    c_b = pow(m_int, 65537, n1)
    res_cm = run_rsa_toolkit(
        "common_modulus",
        {"n": str(n1), "e": "17", "c": str(c_a), "e2": "65537", "c2": str(c_b)},
    )
    assert res_cm["succeeded"] is True
    assert res_cm["m_utf8"] == "FLAG{rsa_ok}"

    # 5. Hastad CRT broadcast (e = 3)
    moduli = []
    for _ in range(3):
        pi = getPrime(128)
        qi = getPrime(128)
        while qi == pi:
            qi = getPrime(128)
        moduli.append(pi * qi)
    pairs = [{"n": str(ni), "c": str(pow(m_int, 3, ni))} for ni in moduli]
    res_hastad = run_rsa_toolkit("hastad_broadcast", {"e": "3", "broadcast_pairs": pairs})
    assert res_hastad["succeeded"] is True
    assert res_hastad["m_utf8"] == "FLAG{rsa_ok}"


def test_local_padding_oracle_simulator_recovers_multiblock() -> None:
    pt = "CTFForge_Local_Padding_Oracle_Test!"  # > 16 bytes => multi-block
    res = simulate_cbc_padding_oracle(plaintext=pt)
    assert res["simulator_only"] is True
    assert res["block_count"] == 3
    assert res["recovered_plaintext_utf8"] == pt
    assert res["total_oracle_queries"] > 0
    assert len(res["blocks"]) == 3


def test_hash_identification_and_digests() -> None:
    sha256_val = hashlib.sha256(b"ctfforge").hexdigest()
    res = analyze_hash_and_digests(sha256_val, mode="identify")
    algs = [item["algorithm"] for item in res["identified"]]
    assert "SHA-256" in algs

    bcrypt_res = analyze_hash_and_digests(
        "$2b$12$abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0", mode="identify"
    )
    assert bcrypt_res["identified"][0]["algorithm"] == "bcrypt"

    comp = analyze_hash_and_digests("ctfforge", mode="compute")
    assert comp["digests"]["sha256"] == sha256_val


def test_autosolve_honesty_and_challenge_api_integration(
    member_client: tuple[TestClient, str],
    admin_client: tuple[TestClient, str],
) -> None:
    # 1. Verified flag pattern through Base64(XOR_0x23(ROT13(flag)))
    flag = "FLAG{crypto_autosolve_verified_6a}"
    rot = run_classical_cipher("caesar", "encrypt", flag, {"shift": 13})["output"]
    xored = bytes(b ^ 0x23 for b in rot.encode("utf-8"))
    payload = base64.b64encode(xored).decode("ascii")

    auto_ok = run_autosolve(payload, max_depth=4)
    assert auto_ok["verified_recovery"] is True
    assert any(
        c["verification_status"] == "verified_flag_pattern" and flag in c["matched_flags"]
        for c in auto_ok["candidates"]
    )

    # 2. Honest unverified behavior when output has no flag pattern
    plain_b64 = base64.b64encode(b"Ordinary English plaintext without any flag wrapper.").decode("ascii")
    auto_unverified = run_autosolve(plain_b64, max_depth=2)
    assert auto_unverified["verified_recovery"] is False
    assert all(
        c["verification_status"] == "unverified_heuristic_candidate"
        for c in auto_unverified["candidates"]
    )

    # 3. API integration + challenge ownership + custom flag redaction + file load
    m_client, m_csrf = member_client
    a_client, a_csrf = admin_client

    ch_resp = a_client.post(
        "/api/v1/challenges",
        json={
            "title": "Crypto 6a",
            "category": "crypto",
            "difficulty": "easy",
            "description": "Multi-layer test",
            "flag_format_regex": r"MYCTF\{[A-Za-z0-9_]{4,32}\}",
            "tags": ["crypto"],
        },
        headers=_csrf_headers(a_csrf),
    )
    assert ch_resp.status_code == 201, ch_resp.text
    cid = ch_resp.json()["id"]

    # Member cannot access Admin's challenge via /crypto/autosolve
    forbidden = m_client.post(
        "/api/v1/crypto/autosolve",
        json={"text": plain_b64, "challenge_id": cid, "max_depth": 2},
        headers=_csrf_headers(m_csrf),
    )
    assert forbidden.status_code == 403

    # Upload an artifact and load it via /crypto/challenges/{cid}/files/{fid}/load
    custom_flag = "MYCTF{layer_two_done}"
    blob_bytes = base64.b64encode(zlib.compress(custom_flag.encode("utf-8"))).decode("ascii").encode("utf-8")
    up = a_client.post(
        f"/api/v1/challenges/{cid}/files",
        files={"file": ("cipher.txt", blob_bytes, "text/plain")},
        headers=_csrf_headers(a_csrf),
    )
    assert up.status_code == 201
    fid = up.json()["id"]

    loaded = a_client.get(f"/api/v1/crypto/challenges/{cid}/files/{fid}/load")
    assert loaded.status_code == 200
    loaded_data = loaded.json()
    assert loaded_data["filename"] == "cipher.txt"

    api_auto = a_client.post(
        "/api/v1/crypto/autosolve",
        json={"text": loaded_data["utf8_text"], "challenge_id": cid, "max_depth": 3},
        headers=_csrf_headers(a_csrf),
    )
    assert api_auto.status_code == 200
    body = api_auto.json()
    assert body["verified_recovery"] is True
    assert any(custom_flag in c["matched_flags"] for c in body["candidates"])

    cat = a_client.get("/api/v1/crypto/catalog")
    assert cat.status_code == 200
    assert "OBSOLETE ALGORITHM" in cat.json()["des_warning"]


def test_p6a_new_01_autosolve_and_classical_bounds_and_prefix_scoring(
    admin_client: tuple[TestClient, str],
) -> None:
    import time
    from engines.crypto.classical import affine_transform

    a_client, a_csrf = admin_client
    headers = _csrf_headers(a_csrf)

    # 1. Max permitted AutoSolve input (8,192 chars) completes boundedly and returns 200
    base_prose = (
        "In classical cryptanalysis natural English text makes statistical scoring deterministic and fast. "
    )
    exact_8192 = (base_prose * 100)[:8192]
    t0 = time.perf_counter()
    ok_auto = a_client.post(
        "/api/v1/crypto/autosolve",
        json={"text": exact_8192, "max_depth": 3},
        headers=headers,
    )
    elapsed_auto = time.perf_counter() - t0
    assert ok_auto.status_code == 200, ok_auto.text
    auto_json = ok_auto.json()
    assert auto_json["states_expanded"] <= 24
    assert auto_json["states_explored"] <= 96
    assert elapsed_auto < 4.0

    # 2. Oversized AutoSolve input (8,193 chars) is rejected with HTTP 422 / ValueError
    over_auto = a_client.post(
        "/api/v1/crypto/autosolve",
        json={"text": "A" * 8193, "max_depth": 2},
        headers=headers,
    )
    assert over_auto.status_code == 422

    # 3. Large classical Affine brute-force (16,384 chars) preserves full output after prefix scoring
    full_plain = (base_prose * 200)[:16384]
    affine_ct = affine_transform(full_plain, 7, 15, decrypt=False)
    t1 = time.perf_counter()
    aff_resp = a_client.post(
        "/api/v1/crypto/classical",
        json={"cipher": "affine", "mode": "bruteforce", "text": affine_ct, "params": {}},
        headers=headers,
    )
    elapsed_aff = time.perf_counter() - t1
    assert aff_resp.status_code == 200, aff_resp.text
    assert aff_resp.json()["output"] == full_plain
    assert len(aff_resp.json()["output"]) == 16384
    assert elapsed_aff < 3.0

    # 4. Oversized classical brute-force (> 16,384 chars) is rejected with HTTP 400
    over_aff = a_client.post(
        "/api/v1/crypto/classical",
        json={"cipher": "affine", "mode": "bruteforce", "text": "B" * 16385, "params": {}},
        headers=headers,
    )
    assert over_aff.status_code == 400


def test_p6a_new_02_rsa_mathematical_correctness_and_verification() -> None:
    # 1. Square modulus n = 101^2 = 10201, true plaintext 42, e = 3 -> phi = 101*100 = 10100
    n_sq = 101 * 101
    c_sq = pow(42, 3, n_sq)
    res_sq = run_rsa_toolkit("fermat", {"n": str(n_sq), "e": "3", "c": str(c_sq)})
    assert res_sq["factored"] is True
    assert res_sq["prime_factorization_complete"] is True
    assert res_sq["succeeded"] is True
    assert res_sq["decryption_verified"] is True
    assert res_sq["m_int"] == "42"

    # 2. Multi-prime modulus n = 3 * 101 * 103 = 31209, true plaintext 42, e = 11 -> phi = 2*100*102 = 20400
    n_3p = 3 * 101 * 103
    c_3p = pow(42, 11, n_3p)
    res_3p = run_rsa_toolkit("trial_division", {"n": str(n_3p), "e": "11", "c": str(c_3p)})
    assert res_3p["factored"] is True
    assert res_3p["prime_factorization_complete"] is True
    assert res_3p["factors"] == ["3", "101", "103"]
    assert res_3p["succeeded"] is True
    assert res_3p["decryption_verified"] is True
    assert res_3p["m_int"] == "42"

    # 3. Unfactored composite cofactor reports partial factorization without claiming decryption success
    big_p = getPrime(128)
    big_q = getPrime(128)
    while big_q == big_p:
        big_q = getPrime(128)
    n_partial = 3 * big_p * big_q
    c_partial = pow(42, 65537, n_partial)
    res_partial = run_rsa_toolkit("trial_division", {"n": str(n_partial), "e": "65537", "c": str(c_partial)})
    assert res_partial["factored"] is True
    assert res_partial["prime_factorization_complete"] is False
    assert res_partial["succeeded"] is False
    assert res_partial["d"] is None

    # 4. Non-invertible exponent e=5 dividing phi(101*103) = 100*102 handled gracefully
    res_noninv = run_rsa_toolkit("trial_division", {"n": str(101 * 103), "e": "5", "c": "7"})
    assert res_noninv["factored"] is True
    assert res_noninv["succeeded"] is False
    assert res_noninv["d"] is None

    # 5. Common Modulus: matching vs mismatched plaintexts
    n_cm = getPrime(128) * getPrime(128)
    m_val = int.from_bytes(b"COMMON_OK", "big")
    res_cm_ok = run_rsa_toolkit(
        "common_modulus",
        {
            "n": str(n_cm),
            "e": "17",
            "c": str(pow(m_val, 17, n_cm)),
            "e2": "65537",
            "c2": str(pow(m_val, 65537, n_cm)),
        },
    )
    assert res_cm_ok["succeeded"] is True
    assert res_cm_ok["decryption_verified"] is True
    assert res_cm_ok["m_utf8"] == "COMMON_OK"

    res_cm_bad = run_rsa_toolkit(
        "common_modulus",
        {
            "n": str(101 * 103),
            "e": "3",
            "c": str(pow(42, 3, 10403)),
            "e2": "5",
            "c2": str(pow(99, 5, 10403)),
        },
    )
    assert res_cm_bad["succeeded"] is False
    assert res_cm_bad["decryption_verified"] is False

    # 6. Hastad Broadcast: valid vs inconsistent ciphertexts
    mods = [1000000007 * 1000000009, 1000000021 * 1000000033, 1000000087 * 1000000093]
    valid_pairs = [{"n": str(ni), "c": str(pow(1234567, 3, ni))} for ni in mods]
    assert run_rsa_toolkit("hastad_broadcast", {"e": "3", "broadcast_pairs": valid_pairs})["succeeded"] is True

    inconsistent_pairs = [
        {"n": str(mods[0]), "c": str(pow(1234567, 3, mods[0]))},
        {"n": str(mods[1]), "c": str(pow(7654321, 3, mods[1]))},
        {"n": str(mods[2]), "c": str(pow(1234567, 3, mods[2]))},
    ]
    bad_hastad = run_rsa_toolkit("hastad_broadcast", {"e": "3", "broadcast_pairs": inconsistent_pairs})
    assert bad_hastad["succeeded"] is False
    assert bad_hastad["decryption_verified"] is False


def test_p6a_new_03_report_redacts_flags_across_findings_notes_description_writeup(
    admin_client: tuple[TestClient, str],
) -> None:
    a_client, a_csrf = admin_client
    headers = _csrf_headers(a_csrf)
    secret_flag = "SECRET{report_leak_closed_6a}"
    safe_note = "Ordinary non-flag technical observation regarding padding structure."

    ch = a_client.post(
        "/api/v1/challenges",
        json={
            "title": "Secret Leak Audit",
            "category": "crypto",
            "difficulty": "medium",
            "description": f"Challenge text leaked {secret_flag} and {safe_note}",
            "flag_format_regex": r"SECRET\{[a-z0-9_]{4,32}\}",
            "tags": ["crypto"],
        },
        headers=headers,
    ).json()
    cid = ch["id"]

    # Confirm encrypted flag in vault
    a_client.post(
        f"/api/v1/challenges/{cid}/flags",
        json={"value": secret_flag, "status": "confirmed", "mark_challenge_solved": False},
        headers=headers,
    )
    # Create finding, note, and writeup containing the plaintext flag alongside non-flag text
    assert (
        a_client.post(
            f"/api/v1/challenges/{cid}/findings",
            json={
                "title": "Crypto Result",
                "category": "crypto",
                "severity": "info",
                "confidence": "confirmed",
                "content": f"{safe_note}\nDecoded: {secret_flag}",
            },
            headers=headers,
        ).status_code
        == 201
    )
    assert (
        a_client.post(
            f"/api/v1/challenges/{cid}/notes",
            json={"title": "Scratch", "content_markdown": f"Draft: {secret_flag}\n{safe_note}"},
            headers=headers,
        ).status_code
        == 201
    )
    assert (
        a_client.put(
            f"/api/v1/challenges/{cid}/writeup",
            json={
                "title": "Final Writeup",
                "content_markdown": f"Recovered {secret_flag}. {safe_note}",
                "lessons_learned": f"Lesson: never expose {secret_flag} directly.",
                "include_flag_explicit": False,
            },
            headers=headers,
        ).status_code
        == 200
    )

    # Default export (include_flag=False) MUST redact plaintext flag everywhere while keeping normal text
    redacted_export = a_client.post(
        f"/api/v1/challenges/{cid}/report/export",
        json={"include_flag": False},
        headers=headers,
    )
    assert redacted_export.status_code == 200
    md_safe = redacted_export.json()["markdown"]
    assert secret_flag not in md_safe
    assert safe_note in md_safe
    assert "***" in md_safe

    # Explicit include_flag=True preserves flag and records audit event
    explicit_export = a_client.post(
        f"/api/v1/challenges/{cid}/report/export",
        json={"include_flag": True},
        headers=headers,
    )
    assert explicit_export.status_code == 200
    md_explicit = explicit_export.json()["markdown"]
    assert secret_flag in md_explicit

    audit_resp = a_client.get("/api/v1/audit?action=report.exported_with_flag")
    assert audit_resp.status_code == 200
    assert any(ev["target_id"] == cid for ev in audit_resp.json()["items"])


def test_p6a_new_04_malformed_inputs_and_integer_bounds_return_4xx(
    admin_client: tuple[TestClient, str],
) -> None:
    a_client, a_csrf = admin_client
    headers = _csrf_headers(a_csrf)

    cases = [
        (
            "/api/v1/crypto/rsa",
            {"attack": "inspect_or_decrypt", "n": "-15", "e": "3", "d": "1", "c": "2"},
        ),
        (
            "/api/v1/crypto/rsa",
            {"attack": "inspect_or_decrypt", "n": "10403", "e": "-3", "c": "2"},
        ),
        (
            "/api/v1/crypto/rsa",
            {"attack": "inspect_or_decrypt", "n": 1 << 9000, "e": "65537"},
        ),
        (
            "/api/v1/crypto/rsa",
            {"attack": "inspect_or_decrypt", "n": "9" * 4097, "e": "65537"},
        ),
        (
            "/api/v1/crypto/classical",
            {"cipher": "caesar", "mode": "decrypt", "text": "abc", "params": {"shift": None}},
        ),
        (
            "/api/v1/crypto/classical",
            {"cipher": "caesar", "mode": "decrypt", "text": "abc", "params": {"shift": [1]}},
        ),
        (
            "/api/v1/crypto/classical",
            {"cipher": "affine", "mode": "decrypt", "text": "abc", "params": {"a": {"bad": 1}}},
        ),
        (
            "/api/v1/crypto/classical",
            {"cipher": "rail_fence", "mode": "bruteforce", "text": "abc", "params": {"max_rails": 999}},
        ),
    ]
    for path, body in cases:
        resp = a_client.post(path, json=body, headers=headers)
        assert 400 <= resp.status_code < 500, f"{path} {body} -> {resp.status_code}: {resp.text}"

    # Non-invertible exponent via /crypto/rsa returns clean 200 with succeeded=False (never 500)
    noninv = a_client.post(
        "/api/v1/crypto/rsa",
        json={"attack": "trial_division", "n": str(101 * 103), "e": "5", "c": "7"},
        headers=headers,
    )
    assert noninv.status_code == 200
    assert noninv.json()["succeeded"] is False


def test_p6a_new_05_xor_autosolve_preserves_payload_past_512_bytes() -> None:
    from engines.crypto.xor import single_byte_xor_sweep

    flag = "FLAG{past_512_byte_boundary_ok}"
    prefix = (
        "Long English preamble text before the actual hidden flag token to exceed 512 bytes cleanly. "
        * 7
    )
    assert len(prefix) > 560
    full_plaintext = prefix + flag
    xor_key = 0x42
    raw_xored = bytes(b ^ xor_key for b in full_plaintext.encode("utf-8"))

    # UI preview remains bounded at <= 512 chars
    sweep = single_byte_xor_sweep(raw_xored, top_k=1)
    assert len(sweep[0]["output_preview"]) <= 512
    assert flag not in sweep[0]["output_preview"]

    # AutoSolve retains full permitted decoded state beyond 512 bytes and verifies the flag
    res = run_autosolve(raw_xored.hex(), max_depth=2)
    assert res["verified_recovery"] is True
    assert any(
        c["verified_flag_match"] is True and flag in c["matched_flags"]
        for c in res["candidates"]
    )


def test_p6a_rem_01_report_redacts_tags_and_filenames_both_endpoints(
    admin_client: tuple[TestClient, str],
) -> None:
    a_client, a_csrf = admin_client
    headers = _csrf_headers(a_csrf)

    default_tag_flag = "FLAG{tag_leak_default_1}"
    custom_tag_flag = "tagsec-custom_99-end"
    filename_flag = "FLAG_file_check"
    custom_file_flag = "tagsec-file_88-end"
    safe_tag = "clean-crypto-tag"

    ch = a_client.post(
        "/api/v1/challenges",
        json={
            "title": "Tag and Filename Redaction Check",
            "category": "crypto",
            "difficulty": "easy",
            "description": "Benign report text must remain visible.",
            "flag_format_regex": r"tagsec-[a-z0-9_]{4,20}-end",
            "tags": [default_tag_flag.lower(), custom_tag_flag, safe_tag],
        },
        headers=headers,
    )
    assert ch.status_code == 201, ch.text
    cid = ch.json()["id"]

    # Mark challenge solved so /reports/export-solved includes it, and upload files whose names embed flags
    assert (
        a_client.patch(
            f"/api/v1/challenges/{cid}",
            json={"status": "solved"},
            headers=headers,
        ).status_code
        == 200
    )
    assert (
        a_client.post(
            f"/api/v1/challenges/{cid}/files",
            files={"file": (f"art_{custom_file_flag}.txt", b"safe content 2\n", "text/plain")},
            headers=headers,
        ).status_code
        == 201
    )

    # Record confirmed flag to verify include_flag=True explicit behavior
    secret_confirmed = "tagsec-vault_77-end"
    a_client.post(
        f"/api/v1/challenges/{cid}/flags",
        json={"value": secret_confirmed, "status": "confirmed", "mark_challenge_solved": False},
        headers=headers,
    )

    # Endpoint 1: POST /api/v1/challenges/{cid}/report/export (include_flag=False)
    exp1 = a_client.post(
        f"/api/v1/challenges/{cid}/report/export",
        json={"include_flag": False},
        headers=headers,
    )
    assert exp1.status_code == 200
    md1 = exp1.json()["markdown"]
    for leaked in (default_tag_flag.lower(), custom_tag_flag, custom_file_flag, secret_confirmed):
        assert leaked not in md1
    assert filename_flag not in md1
    assert safe_tag in md1
    assert "Benign report text must remain visible." in md1

    # Endpoint 2: GET /api/v1/reports/export-solved?include_flag=false
    exp2 = a_client.get("/api/v1/reports/export-solved?include_flag=false")
    assert exp2.status_code == 200
    md2 = exp2.json()["markdown"]
    for leaked in (default_tag_flag.lower(), custom_tag_flag, custom_file_flag, secret_confirmed):
        assert leaked not in md2
    assert safe_tag in md2

    # Explicit include_flag=True still exports confirmed flag and logs audit
    exp_inc = a_client.post(
        f"/api/v1/challenges/{cid}/report/export",
        json={"include_flag": True},
        headers=headers,
    )
    assert exp_inc.status_code == 200
    assert secret_confirmed in exp_inc.json()["markdown"]
    audit_resp = a_client.get("/api/v1/audit?action=report.exported_with_flag")
    assert any(ev["target_id"] == cid for ev in audit_resp.json()["items"])


def test_p6a_rem_02_xor_decoded_byte_limits_and_worst_case_runtime(
    admin_client: tuple[TestClient, str],
) -> None:
    import time

    a_client, a_csrf = admin_client
    headers = _csrf_headers(a_csrf)

    # 1. Oversized decoded bytes (8,193 B) via UTF-8/Base64/Hex rejected cleanly with 4xx
    over_utf8 = "A" * 8193
    over_b64 = base64.b64encode(b"A" * 8193).decode("ascii")
    over_hex = ("41" * 8193)
    for fmt, data in [("utf8", over_utf8), ("base64", over_b64), ("hex", over_hex)]:
        r_brk = a_client.post(
            "/api/v1/crypto/xor",
            json={"mode": "repeating_key_break", "input_data": data, "input_format": fmt},
            headers=headers,
        )
        assert r_brk.status_code == 400
        r_cd = a_client.post(
            "/api/v1/crypto/xor",
            json={"mode": "crib_drag", "input_data": data, "input_format": fmt, "crib": "flag{"},
            headers=headers,
        )
        assert r_cd.status_code == 400

    # 2. Oversized second_ciphertext (> 8,192 B) and oversized crib (> 256 B) rejected with 4xx
    r_c2 = a_client.post(
        "/api/v1/crypto/xor",
        json={
            "mode": "crib_drag",
            "input_data": "41" * 64,
            "input_format": "hex",
            "crib": "flag{",
            "second_ciphertext": "42" * 8193,
        },
        headers=headers,
    )
    assert r_c2.status_code == 400
    r_crib = a_client.post(
        "/api/v1/crypto/xor",
        json={"mode": "crib_drag", "input_data": "41" * 512, "input_format": "hex", "crib": "B" * 257},
        headers=headers,
    )
    assert r_crib.status_code in (400, 422)

    # 3. Worst-case bounded crib_drag (all-printable 8,192 B CT + 256 B crib) runs quickly (< 1.5s)
    t0 = time.perf_counter()
    wc_cd = a_client.post(
        "/api/v1/crypto/xor",
        json={"mode": "crib_drag", "input_data": "00" * 8192, "input_format": "hex", "crib": "A" * 256},
        headers=headers,
    )
    assert wc_cd.status_code == 200
    assert len(wc_cd.json()["matches"]) <= 30
    assert (time.perf_counter() - t0) < 1.5

    # 4. Worst-case bounded repeating_key_break (8,192 B plaintext repeated with 5-byte key) works accurately & fast
    prose = ("In XOR analysis repeated keys align across blocks modulo keysize. " * 200)[:8192]
    ct_8k = bytes(b ^ ord("K3y99"[i % 5]) for i, b in enumerate(prose.encode("utf-8"))).hex()
    t1 = time.perf_counter()
    ok_brk = a_client.post(
        "/api/v1/crypto/xor",
        json={"mode": "repeating_key_break", "input_data": ct_8k, "input_format": "hex"},
        headers=headers,
    )
    assert ok_brk.status_code == 200
    assert ok_brk.json()["best"]["key_utf8"] == "K3y99"
    assert (time.perf_counter() - t1) < 6.0


def test_p6a_clean_01_crib_drag_candidate_selection_and_truncation_disclosure() -> None:
    import time

    import pytest
    from engines.crypto.xor import xor_crib_drag

    def _xor_bytes(a: bytes, b: bytes) -> bytes:
        assert len(a) == len(b)
        return bytes(x ^ y for x, y in zip(a, b))

    crib = b"flag{"

    # 1. English word 'there' at offset 750 behind 746 punctuation-only windows (0x42 ^ b"flag{" == b"$.#%9")
    c_there = (b"\x42" * 750) + _xor_bytes(b"there", crib) + (b"\x42" * 50)
    res_there = xor_crib_drag(c_there, crib)
    assert res_there["total_printable_windows"] > 512
    assert res_there["scored_candidates"] == 512
    assert res_there["candidates_truncated"] is True
    assert res_there["matches_truncated"] is True
    assert res_there["matches"][0]["offset"] == 750
    assert res_there["matches"][0]["recovered_text"] == "there"

    # 2. Alphanumeric key fragment 'k3y_9' at offset 700 behind 696 punctuation-only windows
    c_k3y = (b"\x42" * 700) + _xor_bytes(b"k3y_9", crib)
    res_k3y = xor_crib_drag(c_k3y, crib)
    assert res_k3y["candidates_truncated"] is True
    assert res_k3y["matches"][0]["offset"] == 700
    assert res_k3y["matches"][0]["recovered_text"] == "k3y_9"
    noise_scores = [m["printable_score"] for m in res_k3y["matches"] if m["recovered_text"] == "$.#%9"]
    if noise_scores:
        assert res_k3y["matches"][0]["printable_score"] > max(noise_scores)

    # 3. Valid candidate containing newline ('the\na') at offset 600 behind 596 punctuation windows, plus tab/CR
    c_nl = (b"\x42" * 600) + _xor_bytes(b"the\na", crib)
    res_nl = xor_crib_drag(c_nl, crib)
    assert res_nl["candidates_truncated"] is True
    assert res_nl["matches"][0]["offset"] == 600
    assert res_nl["matches"][0]["recovered_text"] == "the\na"
    assert res_nl["matches"][0]["printable_ratio"] == 1.0

    for ws_sample in (b"he\tlo", b"he\rlo"):
        res_ws = xor_crib_drag(_xor_bytes(ws_sample, crib), crib)
        assert res_ws["matches"][0]["printable_ratio"] == 1.0
        assert res_ws["matches"][0]["recovered_text"] == ws_sample.decode("ascii")

    # 4. Valid candidate 'there' at offset 750 behind 600 lower-printability (0.80) windows
    c_low = (b"\x42\x42\x42\x42\x7a" * 150) + _xor_bytes(b"there", crib)
    res_low = xor_crib_drag(c_low, crib)
    assert res_low["matches"][0]["offset"] == 750
    assert res_low["matches"][0]["recovered_text"] == "there"
    assert res_low["matches"][0]["printable_ratio"] == 1.0

    # 5. Ordinary legitimate two-time-pad crib drag is non-truncated and discloses exact counts
    key = b"my_shared_otp_key_material"
    p1 = b"Hello world! Secret token:"
    p2 = b"Greetings!!  flag{ok_1234}"
    c1 = _xor_bytes(p1, key)
    c2 = _xor_bytes(p2, key)
    res_ok = xor_crib_drag(c1, b"flag{ok_1234}", c2)
    assert res_ok["candidates_truncated"] is False
    assert res_ok["total_printable_windows"] == res_ok["scored_candidates"]
    assert any(m["offset"] == 13 and m["recovered_text"] == "Secret token:" for m in res_ok["matches"])

    # 6. P6A-FINAL-02 Test A — 600-byte zero-prefix duplicate flooding + 'flag{' / 'key_1' at offset 600
    crib_there = b"there"
    ct_flag_flood = (b"\x00" * 600) + _xor_bytes(b"flag{", crib_there)
    res_flag_flood = xor_crib_drag(ct_flag_flood, crib_there)
    assert res_flag_flood["total_printable_windows"] >= 597
    assert res_flag_flood["scored_candidates"] == 512
    assert res_flag_flood["candidates_truncated"] is True
    assert res_flag_flood["matches_truncated"] is True
    assert any(
        m["offset"] == 600 and m["recovered_text"] == "flag{"
        for m in res_flag_flood["matches"]
    )
    there_offsets = {
        m["offset"] for m in res_flag_flood["matches"] if m["recovered_text"] == "there"
    }
    assert len(there_offsets) >= 3

    ct_key_flood = (b"\x00" * 600) + _xor_bytes(b"key_1", crib_there)
    res_key_flood = xor_crib_drag(ct_key_flood, crib_there)
    assert res_key_flood["candidates_truncated"] is True
    assert res_key_flood["matches_truncated"] is True
    assert any(
        m["offset"] == 600 and m["recovered_text"] == "key_1"
        for m in res_key_flood["matches"]
    )

    # 7. P6A-FINAL-02 Test B — 700-byte repeated prefix + 4 distinct later patterns with b"\xff" * 5 spacers
    # Note: 1-byte-overlap boundary windows (4 printable bytes + 1 0xff byte) have ratio 0.80 >= 0.75
    # and enter raw_windows; all 4 intended ratio-1.0 patterns must still survive into final matches.
    spacer = b"\xff" * 5
    ct_multi = (
        (b"\x00" * 700)
        + spacer
        + _xor_bytes(b"flag{", crib_there)  # offset 705
        + spacer
        + _xor_bytes(b"key_1", crib_there)  # offset 715
        + spacer
        + _xor_bytes(b"admin", crib_there)  # offset 725
        + spacer
        + _xor_bytes(b"sec-9", crib_there)  # offset 735
    )
    res_multi = xor_crib_drag(ct_multi, crib_there)
    assert res_multi["total_printable_windows"] > 700
    assert res_multi["scored_candidates"] == 512
    assert res_multi["candidates_truncated"] is True
    assert res_multi["matches_truncated"] is True
    matched_pairs = {(m["offset"], m["recovered_text"]) for m in res_multi["matches"]}
    assert {
        (705, "flag{"),
        (715, "key_1"),
        (725, "admin"),
        (735, "sec-9"),
    }.issubset(matched_pairs)
    assert {(0, "there"), (1, "there"), (2, "there")}.issubset(matched_pairs)

    # 8. P6A-FINAL-02 >512 distinct printable patterns selects top-512 deterministically by pre_rank
    noisy_syms = b"$#%&*+<=>?@^|~"
    sym_chunks = []
    for idx in range(550):
        sym_pat = bytes(
            [
                noisy_syms[idx % 14],
                noisy_syms[(idx // 14) % 14],
                noisy_syms[(idx // 196) % 14],
                ord("$"),
                ord("#"),
            ]
        )
        sym_chunks.append(_xor_bytes(sym_pat, crib) + b"\xff\xff")
    target_distinct_off = len(b"".join(sym_chunks))
    ct_many_distinct = b"".join(sym_chunks) + _xor_bytes(b"there", crib)
    res_many = xor_crib_drag(ct_many_distinct, crib)
    assert res_many["total_printable_windows"] > 550
    assert res_many["scored_candidates"] == 512
    assert res_many["candidates_truncated"] is True
    assert res_many["matches_truncated"] is True
    assert res_many["matches"][0]["offset"] == target_distinct_off
    assert res_many["matches"][0]["recovered_text"] == "there"

    # 9. Exact boundary enforcement preserved (8,192 B succeeds, 8,193 B & 257 B crib fail)
    t0 = time.perf_counter()
    res_bound = xor_crib_drag(b"\x00" * 8192, b"A" * 256)
    assert res_bound["target_length"] == 8192
    assert res_bound["candidates_truncated"] is True
    assert (time.perf_counter() - t0) < 1.0

    with pytest.raises(ValueError, match="8192"):
        xor_crib_drag(b"A" * 8193, b"flag{")
    with pytest.raises(ValueError, match="256"):
        xor_crib_drag(b"A" * 512, b"B" * 257)


def test_p6a_clean_04_report_filename_redacts_default_and_custom_flags(
    admin_client: tuple[TestClient, str],
) -> None:
    a_client, a_csrf = admin_client
    headers = _csrf_headers(a_csrf)

    # 1. Benign title preserves exact "<slug>-report.md"
    safe_ch = a_client.post(
        "/api/v1/challenges",
        json={"title": "RSA Baby Basics", "category": "crypto", "difficulty": "easy"},
        headers=headers,
    )
    assert safe_ch.status_code == 201, safe_ch.text
    safe_data = safe_ch.json()
    safe_exp = a_client.post(
        f"/api/v1/challenges/{safe_data['id']}/report/export",
        json={"include_flag": False},
        headers=headers,
    )
    assert safe_exp.status_code == 200
    assert safe_exp.json()["filename"] == f"{safe_data['slug']}-report.md"

    # 2. Default flag embedded in challenge title/slug must be redacted when include_flag=False
    def_ch = a_client.post(
        "/api/v1/challenges",
        json={
            "title": "Solve FLAG{title_def_secret_42}",
            "category": "crypto",
            "difficulty": "easy",
        },
        headers=headers,
    )
    assert def_ch.status_code == 201, def_ch.text
    def_data = def_ch.json()
    def_id = def_data["id"]

    def_flag = a_client.post(
        f"/api/v1/challenges/{def_id}/flags",
        json={"value": "FLAG{title_def_secret_42}", "status": "confirmed"},
        headers=headers,
    )
    assert def_flag.status_code == 201, def_flag.text
    assert def_flag.json()["value_masked"] == "FLAG{***REDACTED***}"

    def_red = a_client.post(
        f"/api/v1/challenges/{def_id}/report/export",
        json={"include_flag": False},
        headers=headers,
    )
    assert def_red.status_code == 200
    def_red_json = def_red.json()
    assert def_red_json["filename"].endswith("-report.md")
    assert "title_def_secret_42" not in def_red_json["filename"]
    assert "title-def-secret-42" not in def_red_json["filename"]
    assert "title_def_secret_42" not in def_red_json["markdown"]
    assert (
        "_Confirmed flag present (FLAG{***REDACTED***}); plaintext omitted by default._"
        in def_red_json["markdown"]
    )

    def_inc = a_client.post(
        f"/api/v1/challenges/{def_id}/report/export",
        json={"include_flag": True},
        headers=headers,
    )
    assert def_inc.status_code == 200
    assert def_inc.json()["filename"] == f"{def_data['slug']}-report.md"
    assert "FLAG{title_def_secret_42}" in def_inc.json()["markdown"]
    assert "- Confirmed Flag: `FLAG{title_def_secret_42}`" in def_inc.json()["markdown"]

    # 3. Custom flag regex embedded in challenge title/slug must be redacted when include_flag=False
    cust_ch = a_client.post(
        "/api/v1/challenges",
        json={
            "title": "Leak sec-slug99-end here",
            "category": "crypto",
            "difficulty": "medium",
            "flag_format_regex": r"sec-[a-z0-9]{4,20}-end",
        },
        headers=headers,
    )
    assert cust_ch.status_code == 201, cust_ch.text
    cust_data = cust_ch.json()
    cust_id = cust_data["id"]
    from app.db.models import Challenge
    # The stored slug must still exercise the vulnerable input to the exporter.
    with a_client.app.state.session_factory() as db:
        assert "sec-slug99-end" in db.get(Challenge, uuid.UUID(cust_id)).slug
    assert "sec-slug99-end" not in cust_data["slug"]

    cust_red = a_client.post(
        f"/api/v1/challenges/{cust_id}/report/export",
        json={"include_flag": False},
        headers=headers,
    )
    assert cust_red.status_code == 200
    cust_red_json = cust_red.json()
    assert cust_red_json["filename"].endswith("-report.md")
    assert "sec-slug99-end" not in cust_red_json["filename"]
    assert "sec-slug99-end" not in cust_red_json["markdown"]

    cust_inc = a_client.post(
        f"/api/v1/challenges/{cust_id}/report/export",
        json={"include_flag": True},
        headers=headers,
    )
    assert cust_inc.status_code == 200
    assert cust_inc.json()["filename"] == f"{cust_data['slug']}-report.md"
    assert "sec-slug99-end" in cust_inc.json()["markdown"]

    # 4. P6A-FINAL-03 Stale slug after PATCH title rename must NOT leak original flag in filename
    stale_ch = a_client.post(
        "/api/v1/challenges",
        json={
            "title": "Solve FLAG{original_secret_99}",
            "category": "crypto",
            "difficulty": "easy",
        },
        headers=headers,
    )
    assert stale_ch.status_code == 201, stale_ch.text
    stale_data = stale_ch.json()
    stale_id = stale_data["id"]
    # The stored slug must still exercise the vulnerable input to the exporter.
    with a_client.app.state.session_factory() as db:
        assert "original-secret-99" in db.get(Challenge, uuid.UUID(stale_id)).slug
    assert "original-secret-99" not in stale_data["slug"]

    patched_ch = a_client.patch(
        f"/api/v1/challenges/{stale_id}",
        json={"title": "Clean Updated Title"},
        headers=headers,
    )
    assert patched_ch.status_code == 200, patched_ch.text

    stale_exp = a_client.post(
        f"/api/v1/challenges/{stale_id}/report/export",
        json={"include_flag": False},
        headers=headers,
    )
    assert stale_exp.status_code == 200
    stale_exp_json = stale_exp.json()
    assert stale_exp_json["filename"] == "clean-updated-title-report.md"
    assert "original_secret_99" not in stale_exp_json["filename"]
    assert "original-secret-99" not in stale_exp_json["filename"]
    assert "original_secret_99" not in stale_exp_json["markdown"]
    assert "original-secret-99" not in stale_exp_json["markdown"]

    # 5. P6A-FINAL-03 Custom regex with secret characters before '{...}' and multiple matches
    prebrace_ch = a_client.post(
        "/api/v1/challenges",
        json={
            "title": "Challenge sec_99secret42{x} and sec_88other11{x}",
            "category": "crypto",
            "difficulty": "medium",
            "flag_format_regex": r"sec_[a-z0-9]{4,12}\{x\}",
        },
        headers=headers,
    )
    assert prebrace_ch.status_code == 201, prebrace_ch.text
    prebrace_data = prebrace_ch.json()
    prebrace_id = prebrace_data["id"]

    prebrace_flag_create = a_client.post(
        f"/api/v1/challenges/{prebrace_id}/flags",
        json={
            "value": "sec_99secret42{x}",
            "status": "candidate",
            "mark_challenge_solved": False,
        },
        headers=headers,
    )
    assert prebrace_flag_create.status_code == 201, prebrace_flag_create.text
    prebrace_flag_id = prebrace_flag_create.json()["id"]
    assert prebrace_flag_create.json()["value_masked"] == "***REDACTED***"

    prebrace_flag_confirm = a_client.patch(
        f"/api/v1/challenges/{prebrace_id}/flags/{prebrace_flag_id}",
        json={"status": "confirmed", "mark_challenge_solved": True},
        headers=headers,
    )
    assert prebrace_flag_confirm.status_code == 200, prebrace_flag_confirm.text
    assert prebrace_flag_confirm.json()["status"] == "confirmed"
    assert prebrace_flag_confirm.json()["value_masked"] == "***REDACTED***"

    prebrace_red = a_client.post(
        f"/api/v1/challenges/{prebrace_id}/report/export",
        json={"include_flag": False},
        headers=headers,
    )
    assert prebrace_red.status_code == 200
    prebrace_red_json = prebrace_red.json()
    assert prebrace_red_json["filename"].endswith("-report.md")
    for secret_tok in (
        "99secret42",
        "88other11",
        "sec_99secret42",
        "sec_99secret42{x}",
        "sec_88other11{x}",
        "sec-99secret42",
        "sec-88other11",
    ):
        assert secret_tok not in prebrace_red_json["filename"]
        assert secret_tok not in prebrace_red_json["markdown"]
    assert (
        "_Confirmed flag present (***REDACTED***); plaintext omitted by default._"
        in prebrace_red_json["markdown"]
    )

    prebrace_inc = a_client.post(
        f"/api/v1/challenges/{prebrace_id}/report/export",
        json={"include_flag": True},
        headers=headers,
    )
    assert prebrace_inc.status_code == 200
    prebrace_inc_json = prebrace_inc.json()
    assert prebrace_inc_json["filename"] == f"{prebrace_data['slug']}-report.md"
    assert "sec_99secret42{x}" in prebrace_inc_json["markdown"]
    assert "- Confirmed Flag: `sec_99secret42{x}`" in prebrace_inc_json["markdown"]
    assert "sec_88other11{x}" in prebrace_inc_json["markdown"]

    audit_resp = a_client.get("/api/v1/audit?action=report.exported_with_flag")
    assert audit_resp.status_code == 200
    audited_ids = {ev["target_id"] for ev in audit_resp.json()["items"]}
    assert def_id in audited_ids
    assert cust_id in audited_ids
    assert prebrace_id in audited_ids
