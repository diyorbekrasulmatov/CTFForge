"""Controlled local AES-CBC PKCS#7 padding oracle simulator (strictly offline)."""

from __future__ import annotations

import secrets
from typing import Any

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

_BLOCK_SIZE = 16
_MAX_CIPHERTEXT_BYTES = 128  # Max 8 blocks keeps simulation < 20ms


def simulate_cbc_padding_oracle(
    *,
    plaintext: str | None = None,
    input_format: str = "utf8",
    ciphertext_hex: str | None = None,
    iv_hex: str | None = None,
    key_hex: str | None = None,
) -> dict[str, Any]:
    """Simulate Vaudenay byte-by-byte AES-CBC PKCS#7 padding oracle recovery strictly in memory."""
    if key_hex and key_hex.strip():
        key = bytes.fromhex(key_hex.strip())
        if len(key) not in (16, 24, 32):
            raise ValueError("AES key_hex must represent 16, 24, or 32 bytes")
    else:
        key = secrets.token_bytes(16)

    if iv_hex and iv_hex.strip():
        iv = bytes.fromhex(iv_hex.strip())
        if len(iv) != _BLOCK_SIZE:
            raise ValueError("iv_hex must represent exactly 16 bytes")
    else:
        iv = secrets.token_bytes(16)

    if ciphertext_hex and ciphertext_hex.strip():
        ciphertext = bytes.fromhex(ciphertext_hex.strip())
        if len(ciphertext) == 0 or len(ciphertext) % _BLOCK_SIZE != 0:
            raise ValueError("ciphertext_hex must be a non-empty multiple of 16 bytes")
    else:
        if plaintext is None or plaintext == "":
            sample = "CTFForge_CBC_Demo!"
            raw_pt = sample.encode("utf-8")
        elif input_format == "hex":
            raw_pt = bytes.fromhex(plaintext.strip())
        else:
            raw_pt = plaintext.encode("utf-8")
        if len(raw_pt) > _MAX_CIPHERTEXT_BYTES - 1:
            raise ValueError(f"Simulator plaintext exceeds {_MAX_CIPHERTEXT_BYTES - 1}-byte educational cap")
        ciphertext = AES.new(key, AES.MODE_CBC, iv=iv).encrypt(pad(raw_pt, _BLOCK_SIZE))

    if len(ciphertext) > _MAX_CIPHERTEXT_BYTES:
        raise ValueError(f"Simulator ciphertext exceeds {_MAX_CIPHERTEXT_BYTES}-byte (8-block) cap")

    def _local_oracle(test_prev: bytes, target_block: bytes) -> bool:
        dec = AES.new(key, AES.MODE_CBC, iv=test_prev).decrypt(target_block)
        try:
            unpad(dec, _BLOCK_SIZE)
            return True
        except ValueError:
            return False

    blocks = [ciphertext[i : i + _BLOCK_SIZE] for i in range(0, len(ciphertext), _BLOCK_SIZE)]
    prev_blocks = [iv] + blocks[:-1]

    total_queries = 0
    block_traces: list[dict[str, Any]] = []
    recovered_padded = bytearray()

    for blk_idx, (prev_blk, cur_blk) in enumerate(zip(prev_blocks, blocks)):
        intermediate = bytearray(_BLOCK_SIZE)
        queries_this_block = 0

        for pos in range(_BLOCK_SIZE - 1, -1, -1):
            pad_byte = _BLOCK_SIZE - pos
            crafted = bytearray(_BLOCK_SIZE)
            for j in range(pos + 1, _BLOCK_SIZE):
                crafted[j] = intermediate[j] ^ pad_byte

            valid_guesses: list[int] = []
            for guess in range(256):
                crafted[pos] = guess
                queries_this_block += 1
                total_queries += 1
                if _local_oracle(bytes(crafted), cur_blk):
                    valid_guesses.append(guess)

            chosen_guess: int | None = None
            if len(valid_guesses) == 1:
                chosen_guess = valid_guesses[0]
            elif len(valid_guesses) > 1:
                # Disambiguate false-positive accidental multi-byte padding when pos == 15
                for g in valid_guesses:
                    if pos > 0:
                        check = bytearray(crafted)
                        check[pos] = g
                        check[pos - 1] ^= 0x01
                        queries_this_block += 1
                        total_queries += 1
                        if _local_oracle(bytes(check), cur_blk):
                            chosen_guess = g
                            break
                if chosen_guess is None:
                    chosen_guess = valid_guesses[0]

            if chosen_guess is None:
                raise RuntimeError(f"Local padding oracle failed to find valid padding byte at block {blk_idx}, pos {pos}")
            intermediate[pos] = chosen_guess ^ pad_byte

        plaintext_block = bytes(intermediate[i] ^ prev_blk[i] for i in range(_BLOCK_SIZE))
        recovered_padded.extend(plaintext_block)
        block_traces.append(
            {
                "block_index": blk_idx,
                "previous_block_hex": prev_blk.hex(),
                "ciphertext_block_hex": cur_blk.hex(),
                "intermediate_state_hex": bytes(intermediate).hex(),
                "recovered_block_hex": plaintext_block.hex(),
                "recovered_ascii": "".join(chr(b) if 32 <= b <= 126 else "." for b in plaintext_block),
                "oracle_queries_used": queries_this_block,
            }
        )

    recovered_bytes = bytes(recovered_padded)
    pad_len = recovered_bytes[-1]
    unpadded = unpad(recovered_bytes, _BLOCK_SIZE)

    return {
        "simulator_only": True,
        "local_key_hex": key.hex(),
        "iv_hex": iv.hex(),
        "ciphertext_hex": ciphertext.hex(),
        "block_count": len(blocks),
        "total_oracle_queries": total_queries,
        "blocks": block_traces,
        "recovered_padded_hex": recovered_bytes.hex(),
        "pkcs7_pad_len": pad_len,
        "recovered_plaintext_hex": unpadded.hex(),
        "recovered_plaintext_utf8": unpadded.decode("utf-8", errors="replace"),
        "explanation": (
            "Demonstrates Vaudenay's CBC padding oracle attack strictly against an isolated local AES-CBC oracle: "
            "each byte of D_K(C_i) is solved via valid PKCS#7 padding queries and XORed with C_{i-1} to recover plaintext."
        ),
        "limitations": (
            "Controlled offline educational simulator only (capped at 8 blocks / 128 bytes); makes zero network requests. "
            "Mitigation: use authenticated encryption (AES-GCM / ChaCha20-Poly1305) or Encrypt-then-MAC before decrypting."
        ),
    }
