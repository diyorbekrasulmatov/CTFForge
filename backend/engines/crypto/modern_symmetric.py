"""Modern symmetric ciphers (AES, ChaCha20) and legacy/obsolete DES inspection."""

from __future__ import annotations

import base64
from typing import Any

from Crypto.Cipher import AES, DES, ChaCha20
from Crypto.Util.Padding import pad, unpad

from engines.crypto.xor import parse_input_bytes

DES_OBSOLETE_WARNING = (
    "OBSOLETE ALGORITHM: DES (56-bit key, 64-bit block) is cryptographically broken and insecure. "
    "It is included in CTFForge strictly for legacy and educational CTF challenge analysis."
)


def detect_ecb_blocks(ciphertext: bytes, block_size: int = 16) -> dict[str, Any]:
    """Detect repeated ciphertext blocks indicative of deterministic ECB mode encryption."""
    if block_size <= 0:
        raise ValueError("block_size must be positive")
    total_blocks = len(ciphertext) // block_size
    if total_blocks == 0:
        return {
            "block_size": block_size,
            "total_blocks": 0,
            "unique_blocks": 0,
            "repeated_block_count": 0,
            "ecb_detected": False,
        }
    seen: dict[bytes, list[int]] = {}
    for idx in range(total_blocks):
        blk = ciphertext[idx * block_size : (idx + 1) * block_size]
        seen.setdefault(blk, []).append(idx)
    duplicates = [
        {"block_hex": blk.hex(), "block_indices": indices}
        for blk, indices in seen.items()
        if len(indices) > 1
    ]
    return {
        "block_size": block_size,
        "total_blocks": total_blocks,
        "unique_blocks": len(seen),
        "repeated_block_count": len(duplicates),
        "repeated_blocks": duplicates[:16],
        "ecb_detected": len(duplicates) > 0,
    }


def _apply_padding(raw: bytes, block_size: int, padding: str) -> bytes:
    if padding == "pkcs7":
        return pad(raw, block_size)
    if padding == "none":
        if len(raw) % block_size != 0:
            raise ValueError(
                f"Input length ({len(raw)} B) must be a multiple of block size ({block_size} B) when padding='none'"
            )
        return raw
    raise ValueError(f"Unsupported padding mode: {padding!r}")


_ALLOWED_SYMMETRIC_MODES: dict[str, frozenset[str]] = {
    "aes": frozenset({"ecb", "cbc", "ctr", "gcm"}),
    "des": frozenset({"ecb", "cbc"}),
    "chacha20": frozenset({"stream"}),
}
_ALLOWED_SYMMETRIC_OPERATIONS: frozenset[str] = frozenset({"encrypt", "decrypt", "inspect_ecb"})


def _remove_padding(raw: bytes, block_size: int, padding: str) -> bytes:
    if padding == "pkcs7":
        return unpad(raw, block_size)
    if padding == "none":
        return raw
    raise ValueError(f"Unsupported padding mode: {padding!r}")


def run_symmetric_cipher(
    *,
    algorithm: str,
    mode: str,
    operation: str,
    input_data: str,
    input_format: str = "hex",
    key: str = "",
    key_format: str = "hex",
    iv_or_nonce: str = "",
    iv_format: str = "hex",
    aad: str = "",
    tag: str = "",
    padding: str = "pkcs7",
) -> dict[str, Any]:
    """Execute bounded AES / ChaCha20 / legacy DES encryption, decryption, or ECB detection."""
    alg = algorithm.strip().lower()
    m = mode.strip().lower()
    op = operation.strip().lower()
    pad_mode = padding.strip().lower()

    allowed_modes = _ALLOWED_SYMMETRIC_MODES.get(alg)
    if allowed_modes is None:
        raise ValueError(f"Unsupported symmetric algorithm: {algorithm!r}")
    if op not in _ALLOWED_SYMMETRIC_OPERATIONS:
        raise ValueError(
            f"Unsupported symmetric operation: {operation!r}. Allowed operations: decrypt, encrypt, inspect_ecb"
        )
    if m not in allowed_modes:
        allowed_list = ", ".join(sorted(allowed_modes))
        raise ValueError(
            f"Unsupported mode {mode!r} for algorithm {alg!r}. Allowed modes: {allowed_list}"
        )
    if alg == "chacha20" and op == "inspect_ecb":
        raise ValueError("ECB block inspection is only supported for block ciphers (AES, DES), not ChaCha20")
    if alg in ("aes", "des") and m in ("ecb", "cbc") and op in ("encrypt", "decrypt") and pad_mode not in ("pkcs7", "none"):
        raise ValueError(f"Unsupported padding mode: {padding!r}")

    data = parse_input_bytes(input_data, input_format)
    warnings: list[str] = []
    obsolete = False

    if alg == "des":
        obsolete = True
        warnings.append(DES_OBSOLETE_WARNING)
        block_size = 8
    elif alg == "aes":
        block_size = 16
    elif alg == "chacha20":
        block_size = 64
    else:
        raise ValueError(f"Unsupported symmetric algorithm: {algorithm!r}")

    ecb_info = detect_ecb_blocks(data, block_size=block_size) if alg in ("aes", "des") else None

    if op == "inspect_ecb":
        return {
            "algorithm": alg,
            "mode": m,
            "operation": op,
            "obsolete_algorithm": obsolete,
            "warnings": warnings,
            "ecb_analysis": ecb_info,
            "explanation": "Splits ciphertext into fixed blocks and checks for identical blocks leaking plaintext equality under ECB.",
            "limitations": "Repeated blocks require identical aligned plaintext blocks; non-ECB modes randomize blocks via IVs/nonces.",
        }

    key_bytes = parse_input_bytes(key, key_format)
    iv_bytes = parse_input_bytes(iv_or_nonce, iv_format) if iv_or_nonce.strip() else b""
    tag_bytes = bytes.fromhex(tag.strip()) if tag.strip() else b""
    aad_bytes = aad.encode("utf-8") if aad else b""

    out_tag_hex: str | None = None

    if alg == "aes":
        if len(key_bytes) not in (16, 24, 32):
            raise ValueError(f"AES key must be 16, 24, or 32 bytes (got {len(key_bytes)})")
        if m == "ecb":
            warnings.append("AES-ECB is deterministic and leaks equal plaintext blocks; never use for confidential multi-block data.")
            cipher_obj = AES.new(key_bytes, AES.MODE_ECB)
            if op == "encrypt":
                out_bytes = cipher_obj.encrypt(_apply_padding(data, 16, pad_mode))
            elif op == "decrypt":
                out_bytes = _remove_padding(cipher_obj.decrypt(data), 16, pad_mode)
            else:
                raise ValueError(f"Unsupported operation: {operation!r}")
        elif m == "cbc":
            if len(iv_bytes) != 16:
                raise ValueError(f"AES-CBC requires a 16-byte IV (got {len(iv_bytes)})")
            cipher_obj = AES.new(key_bytes, AES.MODE_CBC, iv=iv_bytes)
            if op == "encrypt":
                out_bytes = cipher_obj.encrypt(_apply_padding(data, 16, pad_mode))
            elif op == "decrypt":
                out_bytes = _remove_padding(cipher_obj.decrypt(data), 16, pad_mode)
            else:
                raise ValueError(f"Unsupported operation: {operation!r}")
        elif m == "ctr":
            if len(iv_bytes) not in (8, 12, 16):
                raise ValueError("AES-CTR nonce/counter prefix must be 8, 12, or 16 bytes")
            if len(iv_bytes) == 16:
                # Full initial counter block via empty nonce
                cipher_obj = AES.new(key_bytes, AES.MODE_CTR, nonce=b"", initial_value=iv_bytes)
            else:
                cipher_obj = AES.new(key_bytes, AES.MODE_CTR, nonce=iv_bytes)
            out_bytes = cipher_obj.encrypt(data) if op == "encrypt" else cipher_obj.decrypt(data)
        elif m == "gcm":
            if not iv_bytes:
                raise ValueError("AES-GCM requires a nonce (typically 12 bytes)")
            cipher_obj = AES.new(key_bytes, AES.MODE_GCM, nonce=iv_bytes)
            if aad_bytes:
                cipher_obj.update(aad_bytes)
            if op == "encrypt":
                out_bytes, gcm_tag = cipher_obj.encrypt_and_digest(data)
                out_tag_hex = gcm_tag.hex()
            elif op == "decrypt":
                if not tag_bytes:
                    raise ValueError("AES-GCM decryption requires an authentication tag (hex)")
                out_bytes = cipher_obj.decrypt_and_verify(data, tag_bytes)
            else:
                raise ValueError(f"Unsupported operation: {operation!r}")
        else:
            raise ValueError(f"Unsupported AES mode: {mode!r}")

    elif alg == "des":
        if len(key_bytes) != 8:
            raise ValueError(f"DES requires an 8-byte (64-bit, 56-effective-bit) key (got {len(key_bytes)})")
        if m == "ecb":
            cipher_obj = DES.new(key_bytes, DES.MODE_ECB)
            if op == "encrypt":
                out_bytes = cipher_obj.encrypt(_apply_padding(data, 8, pad_mode))
            elif op == "decrypt":
                out_bytes = _remove_padding(cipher_obj.decrypt(data), 8, pad_mode)
            else:
                raise ValueError(f"Unsupported operation: {operation!r}")
        elif m == "cbc":
            if len(iv_bytes) != 8:
                raise ValueError(f"DES-CBC requires an 8-byte IV (got {len(iv_bytes)})")
            cipher_obj = DES.new(key_bytes, DES.MODE_CBC, iv=iv_bytes)
            if op == "encrypt":
                out_bytes = cipher_obj.encrypt(_apply_padding(data, 8, pad_mode))
            elif op == "decrypt":
                out_bytes = _remove_padding(cipher_obj.decrypt(data), 8, pad_mode)
            else:
                raise ValueError(f"Unsupported operation: {operation!r}")
        else:
            raise ValueError(f"Unsupported DES mode: {mode!r} (only ecb and cbc are supported for legacy DES)")

    else:  # chacha20
        if len(key_bytes) != 32:
            raise ValueError(f"ChaCha20 requires a 32-byte key (got {len(key_bytes)})")
        if len(iv_bytes) not in (8, 12):
            raise ValueError(f"ChaCha20 requires an 8-byte or 12-byte nonce (got {len(iv_bytes)})")
        cipher_obj = ChaCha20.new(key=key_bytes, nonce=iv_bytes)
        out_bytes = cipher_obj.encrypt(data) if op == "encrypt" else cipher_obj.decrypt(data)

    return {
        "algorithm": alg,
        "mode": m,
        "operation": op,
        "obsolete_algorithm": obsolete,
        "warnings": warnings,
        "output_hex": out_bytes.hex(),
        "output_base64": base64.b64encode(out_bytes).decode("ascii"),
        "output_utf8": out_bytes.decode("utf-8", errors="replace"),
        "tag_hex": out_tag_hex,
        "ecb_analysis": detect_ecb_blocks(out_bytes if op == "encrypt" else data, block_size=block_size)
        if alg in ("aes", "des")
        else None,
        "explanation": (
            f"Executed {alg.upper()}-{m.upper()} ({op}) locally via PyCryptodome."
            + (f" {DES_OBSOLETE_WARNING}" if obsolete else "")
        ),
        "limitations": (
            DES_OBSOLETE_WARNING
            if obsolete
            else "Unauthenticated modes (ECB/CBC/CTR/raw ChaCha20) do not verify integrity; prefer AEAD (AES-GCM) in production."
        ),
    }
