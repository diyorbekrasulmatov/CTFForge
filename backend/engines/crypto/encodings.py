"""Multi-format encoding codecs and deterministic step-by-step recipe execution."""

from __future__ import annotations

import base64
import html
import re
import urllib.parse
import zlib
from typing import Any

from engines.crypto.classical import (
    atbash_transform,
    caesar_transform,
    morse_transform,
    rail_fence_transform,
    vigenere_transform,
)
from engines.crypto.frequency import shannon_entropy
from engines.crypto.xor import parse_input_bytes, repeating_key_xor
from engines.flags import validate_safe_flag_regex

_BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BASE58_MAP = {ch: idx for idx, ch in enumerate(_BASE58_ALPHABET)}
_MAX_DECOMPRESS_BYTES = 262_144
_MAX_RECIPE_STEPS = 12
_MAX_STEP_OUTPUT_CHARS = 65_536
_MAX_BASE58_INPUT_BYTES = 4_096
_MAX_BASE58_ENCODED_CHARS = 6_000
_MAX_XOR_KEY_BYTES = 256
_MAX_REGEX_EXTRACT_PATTERN_LEN = 128
_MAX_REGEX_EXTRACT_MATCHES = 64

SUPPORTED_OPERATIONS: tuple[dict[str, Any], ...] = (
    {"id": "base64_decode", "label": "Base64 Decode", "category": "encoding", "params": []},
    {"id": "base64_encode", "label": "Base64 Encode", "category": "encoding", "params": []},
    {"id": "base64url_decode", "label": "Base64URL Decode", "category": "encoding", "params": []},
    {"id": "base64url_encode", "label": "Base64URL Encode", "category": "encoding", "params": []},
    {"id": "base32_decode", "label": "Base32 Decode", "category": "encoding", "params": []},
    {"id": "base32_encode", "label": "Base32 Encode", "category": "encoding", "params": []},
    {"id": "hex_decode", "label": "Hex Decode", "category": "encoding", "params": []},
    {"id": "hex_encode", "label": "Hex Encode", "category": "encoding", "params": []},
    {"id": "ascii85_decode", "label": "Ascii85 Decode", "category": "encoding", "params": []},
    {"id": "ascii85_encode", "label": "Ascii85 Encode", "category": "encoding", "params": []},
    {"id": "base85_decode", "label": "Base85 (RFC 1924) Decode", "category": "encoding", "params": []},
    {"id": "base85_encode", "label": "Base85 (RFC 1924) Encode", "category": "encoding", "params": []},
    {"id": "base58_decode", "label": "Base58 Decode", "category": "encoding", "params": []},
    {"id": "base58_encode", "label": "Base58 Encode", "category": "encoding", "params": []},
    {"id": "url_decode", "label": "URL Decode", "category": "encoding", "params": []},
    {"id": "url_encode", "label": "URL Encode", "category": "encoding", "params": []},
    {"id": "html_decode", "label": "HTML Entity Decode", "category": "encoding", "params": []},
    {"id": "html_encode", "label": "HTML Entity Encode", "category": "encoding", "params": []},
    {"id": "rot13", "label": "ROT13", "category": "substitution", "params": []},
    {"id": "rot47", "label": "ROT47", "category": "substitution", "params": []},
    {"id": "rot5", "label": "ROT5 (Digits)", "category": "substitution", "params": []},
    {"id": "rot18", "label": "ROT18 (ROT13+ROT5)", "category": "substitution", "params": []},
    {"id": "atbash", "label": "Atbash (A<->Z)", "category": "substitution", "params": []},
    {
        "id": "caesar_shift",
        "label": "Caesar Shift",
        "category": "substitution",
        "params": [{"name": "shift", "label": "Shift (-25..25)", "type": "int", "default": 3, "min": -25, "max": 25}],
    },
    {
        "id": "vigenere_decrypt",
        "label": "Vigenere Decrypt",
        "category": "cipher",
        "params": [{"name": "key", "label": "Alpha Key", "type": "string", "default": "KEY"}],
    },
    {
        "id": "vigenere_encrypt",
        "label": "Vigenere Encrypt",
        "category": "cipher",
        "params": [{"name": "key", "label": "Alpha Key", "type": "string", "default": "KEY"}],
    },
    {
        "id": "rail_fence_decrypt",
        "label": "Rail Fence Decrypt",
        "category": "cipher",
        "params": [{"name": "rails", "label": "Rails (2..12)", "type": "int", "default": 3, "min": 2, "max": 12}],
    },
    {
        "id": "xor_key",
        "label": "XOR With Key",
        "category": "bitwise",
        "params": [
            {"name": "key", "label": "Key", "type": "string", "default": "20"},
            {"name": "key_format", "label": "Key Format", "type": "select", "default": "hex", "options": ["hex", "utf8"]},
        ],
    },
    {"id": "morse_decode", "label": "Morse Decode", "category": "encoding", "params": []},
    {"id": "morse_encode", "label": "Morse Encode", "category": "encoding", "params": []},
    {"id": "a1z26_decode", "label": "A1Z26 Decode", "category": "encoding", "params": []},
    {"id": "binary_decode", "label": "Binary (8-bit) Decode", "category": "radix", "params": []},
    {"id": "binary_encode", "label": "Binary (8-bit) Encode", "category": "radix", "params": []},
    {"id": "octal_decode", "label": "Octal Decode", "category": "radix", "params": []},
    {"id": "octal_encode", "label": "Octal Encode", "category": "radix", "params": []},
    {"id": "decimal_decode", "label": "Decimal Byte Decode", "category": "radix", "params": []},
    {"id": "decimal_encode", "label": "Decimal Byte Encode", "category": "radix", "params": []},
    {"id": "reverse_text", "label": "Reverse Characters", "category": "transform", "params": []},
    {"id": "strip_whitespace", "label": "Strip Whitespace", "category": "transform", "params": []},
    {
        "id": "regex_extract",
        "label": "Regex Extract Matches",
        "category": "extract",
        "params": [{"name": "pattern", "label": "Safe Regex Pattern", "type": "string", "default": r"CTF\{[^}]+\}"}],
    },
    {"id": "zlib_base64_decode", "label": "Zlib + Base64 Decompress", "category": "compression", "params": []},
    {"id": "zlib_base64_encode", "label": "Zlib + Base64 Compress", "category": "compression", "params": []},
    {"id": "gzip_base64_decode", "label": "Gzip + Base64 Decompress", "category": "compression", "params": []},
    {"id": "gzip_base64_encode", "label": "Gzip + Base64 Compress", "category": "compression", "params": []},
)

_OPERATION_IDS = frozenset(op["id"] for op in SUPPORTED_OPERATIONS)


def _bytes_to_text(raw: bytes) -> str:
    return raw.decode("utf-8", errors="surrogateescape").encode("utf-8", errors="replace").decode("utf-8", errors="replace")


def _safe_decode_bytes(raw: bytes) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1")


def _base58_encode(data: bytes) -> str:
    if len(data) > _MAX_BASE58_INPUT_BYTES:
        raise ValueError(
            f"Base58 encode input exceeds {_MAX_BASE58_INPUT_BYTES}-byte safety limit"
        )
    num = int.from_bytes(data, "big")
    chars: list[str] = []
    while num > 0:
        num, rem = divmod(num, 58)
        chars.append(_BASE58_ALPHABET[rem])
    leading_zeros = 0
    for b in data:
        if b == 0:
            leading_zeros += 1
        else:
            break
    return ("1" * leading_zeros) + "".join(reversed(chars))


def _base58_decode(text: str) -> bytes:
    cleaned = text.strip()
    if not cleaned:
        raise ValueError("Empty Base58 input")
    if len(cleaned) > _MAX_BASE58_ENCODED_CHARS:
        raise ValueError(
            f"Base58 decode input exceeds {_MAX_BASE58_ENCODED_CHARS}-character safety limit"
        )
    num = 0
    for ch in cleaned:
        idx = _BASE58_MAP.get(ch)
        if idx is None:
            raise ValueError(f"Invalid Base58 character: {ch!r}")
        num = num * 58 + idx
    raw = num.to_bytes((num.bit_length() + 7) // 8, "big") if num > 0 else b""
    leading_zeros = len(cleaned) - len(cleaned.lstrip("1"))
    out = (b"\x00" * leading_zeros) + raw
    if len(out) > _MAX_BASE58_INPUT_BYTES:
        raise ValueError(
            f"Base58 decoded output exceeds {_MAX_BASE58_INPUT_BYTES}-byte safety limit"
        )
    return out


def _rot13(text: str) -> str:
    out: list[str] = []
    for ch in text:
        if "a" <= ch <= "z":
            out.append(chr(ord("a") + (ord(ch) - ord("a") + 13) % 26))
        elif "A" <= ch <= "Z":
            out.append(chr(ord("A") + (ord(ch) - ord("A") + 13) % 26))
        else:
            out.append(ch)
    return "".join(out)


def _rot47(text: str) -> str:
    out: list[str] = []
    for ch in text:
        code = ord(ch)
        if 33 <= code <= 126:
            out.append(chr(33 + (code - 33 + 47) % 94))
        else:
            out.append(ch)
    return "".join(out)


def _bounded_zlib_decompress(compressed: bytes, *, wbits: int = zlib.MAX_WBITS) -> bytes:
    decomp = zlib.decompressobj(wbits=wbits)
    out = decomp.decompress(compressed, _MAX_DECOMPRESS_BYTES + 1)
    if len(out) > _MAX_DECOMPRESS_BYTES or not decomp.eof:
        raise ValueError(f"Decompressed output exceeds {_MAX_DECOMPRESS_BYTES}-byte safety bound")
    return out


def _rot5(text: str) -> str:
    return "".join(chr(ord("0") + (ord(ch) - ord("0") + 5) % 10) if "0" <= ch <= "9" else ch for ch in text)


def _a1z26_decode(text: str) -> str:
    tokens = [t for t in re.split(r"[\s,\-]+", text.strip()) if t]
    if not tokens:
        raise ValueError("Empty A1Z26 input")
    out: list[str] = []
    for tok in tokens:
        if not tok.isdigit():
            raise ValueError(f"Invalid A1Z26 token: {tok!r}")
        val = int(tok, 10)
        if not (1 <= val <= 26):
            raise ValueError(f"A1Z26 value out of range 1..26: {val}")
        out.append(chr(ord("A") + val - 1))
    return "".join(out)


def _require_int_param(params: dict[str, Any], name: str, *, default: int, min_val: int, max_val: int) -> int:
    raw = params.get(name, default)
    if isinstance(raw, bool):
        raise ValueError(f"Parameter '{name}' must be an integer")
    try:
        val = int(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Parameter '{name}' must be an integer") from exc
    if not (min_val <= val <= max_val):
        raise ValueError(f"Parameter '{name}' must be between {min_val} and {max_val}")
    return val


def normalize_step(step: str | dict[str, Any]) -> tuple[str, dict[str, Any]]:
    """Normalize a recipe step spec from string ID or dict {op, params}."""
    if isinstance(step, str):
        op = step.strip()
        raw_params: dict[str, Any] = {}
    elif isinstance(step, dict):
        op = str(step.get("op") or step.get("operation") or "").strip()
        raw_obj = step.get("params") or {}
        if not isinstance(raw_obj, dict):
            raise ValueError("Step params must be an object")
        raw_params = dict(raw_obj)
    else:
        raise ValueError("Invalid recipe step entry")
    if op not in _OPERATION_IDS:
        raise ValueError("Unsupported recipe operation")
    return op, raw_params


def _binary_decode(text: str) -> str:
    cleaned = text.strip()
    if not cleaned:
        raise ValueError("Empty binary input")
    tokens = re.split(r"[\s,;]+", cleaned)
    if len(tokens) == 1 and len(tokens[0]) >= 8 and len(tokens[0]) % 8 == 0:
        bits = tokens[0]
        tokens = [bits[i : i + 8] for i in range(0, len(bits), 8)]
    raw_bytes = bytearray()
    for tok in tokens:
        if not tok or not all(c in "01" for c in tok) or len(tok) > 8:
            raise ValueError(f"Invalid 8-bit binary token: {tok!r}")
        raw_bytes.append(int(tok, 2))
    return _safe_decode_bytes(bytes(raw_bytes))


def _octal_decode(text: str) -> str:
    tokens = [t for t in re.split(r"[\s,;\\]+", text.strip()) if t]
    if not tokens:
        raise ValueError("Empty octal input")
    raw_bytes = bytearray()
    for tok in tokens:
        if tok.startswith("0o"):
            tok = tok[2:]
        if not all(c in "01234567" for c in tok):
            raise ValueError(f"Invalid octal token: {tok!r}")
        val = int(tok, 8)
        if not (0 <= val <= 255):
            raise ValueError(f"Octal value out of byte range: {val}")
        raw_bytes.append(val)
    return _safe_decode_bytes(bytes(raw_bytes))


def _decimal_decode(text: str) -> str:
    tokens = [t for t in re.split(r"[\s,;]+", text.strip()) if t]
    if not tokens:
        raise ValueError("Empty decimal input")
    raw_bytes = bytearray()
    for tok in tokens:
        if not tok.isdigit():
            raise ValueError(f"Invalid decimal byte token: {tok!r}")
        val = int(tok, 10)
        if not (0 <= val <= 255):
            raise ValueError(f"Decimal value out of byte range: {val}")
        raw_bytes.append(val)
    return _safe_decode_bytes(bytes(raw_bytes))


def apply_encoding_step(
    text: str,
    operation: str,
    params: dict[str, Any] | None = None,
) -> str:
    """Apply a single validated encoding or transform operation to text."""
    if operation not in _OPERATION_IDS:
        raise ValueError("Unsupported operation")
    cfg = dict(params or {})

    if operation == "base64_decode":
        cleaned = re.sub(r"\s+", "", text)
        if not cleaned:
            raise ValueError("Empty Base64 input")
        padded = cleaned + ("=" * ((4 - len(cleaned) % 4) % 4))
        return _safe_decode_bytes(base64.b64decode(padded, validate=True))
    if operation == "base64_encode":
        return base64.b64encode(text.encode("utf-8")).decode("ascii")

    if operation == "base64url_decode":
        cleaned = re.sub(r"\s+", "", text)
        if not cleaned or not re.fullmatch(r"[A-Za-z0-9_\-=]+", cleaned):
            raise ValueError("Invalid Base64URL input")
        padded = cleaned + ("=" * ((4 - len(cleaned) % 4) % 4))
        return _safe_decode_bytes(base64.urlsafe_b64decode(padded))
    if operation == "base64url_encode":
        return base64.urlsafe_b64encode(text.encode("utf-8")).decode("ascii").rstrip("=")

    if operation == "base32_decode":
        cleaned = re.sub(r"\s+", "", text).upper()
        if not cleaned:
            raise ValueError("Empty Base32 input")
        padded = cleaned + ("=" * ((8 - len(cleaned) % 8) % 8))
        return _safe_decode_bytes(base64.b32decode(padded, casefold=False))
    if operation == "base32_encode":
        return base64.b32encode(text.encode("utf-8")).decode("ascii")

    if operation == "hex_decode":
        cleaned = text.strip()
        if cleaned.startswith(("0x", "0X")):
            cleaned = cleaned[2:]
        cleaned = re.sub(r"[\s:\\-]+", "", cleaned)
        if not cleaned:
            raise ValueError("Empty hex input")
        return _safe_decode_bytes(bytes.fromhex(cleaned))
    if operation == "hex_encode":
        return text.encode("utf-8").hex()

    if operation == "ascii85_decode":
        cleaned = text.strip()
        if not cleaned:
            raise ValueError("Empty Ascii85 input")
        return _safe_decode_bytes(base64.a85decode(cleaned, adobe=cleaned.startswith("<~")))
    if operation == "ascii85_encode":
        return base64.a85encode(text.encode("utf-8")).decode("ascii")

    if operation == "base85_decode":
        cleaned = re.sub(r"\s+", "", text)
        if not cleaned:
            raise ValueError("Empty Base85 input")
        return _safe_decode_bytes(base64.b85decode(cleaned))
    if operation == "base85_encode":
        return base64.b85encode(text.encode("utf-8")).decode("ascii")

    if operation == "base58_decode":
        return _safe_decode_bytes(_base58_decode(text))
    if operation == "base58_encode":
        return _base58_encode(text.encode("utf-8"))

    if operation == "url_decode":
        return urllib.parse.unquote(text)
    if operation == "url_encode":
        return urllib.parse.quote(text, safe="")

    if operation == "html_decode":
        return html.unescape(text)
    if operation == "html_encode":
        return html.escape(text, quote=True)

    if operation == "rot13":
        return _rot13(text)
    if operation == "rot47":
        return _rot47(text)
    if operation == "rot5":
        return _rot5(text)
    if operation == "rot18":
        return _rot5(_rot13(text))
    if operation == "atbash":
        return atbash_transform(text)
    if operation == "caesar_shift":
        shift = _require_int_param(cfg, "shift", default=3, min_val=-25, max_val=25)
        return caesar_transform(text, shift, decrypt=False)
    if operation in ("vigenere_decrypt", "vigenere_encrypt"):
        key = str(cfg.get("key") or "").strip()
        if not key or len(key) > 64:
            raise ValueError("Vigenere key must be 1..64 characters")
        return vigenere_transform(text, key, decrypt=(operation == "vigenere_decrypt"))
    if operation == "rail_fence_decrypt":
        rails = _require_int_param(cfg, "rails", default=3, min_val=2, max_val=12)
        return rail_fence_transform(text, rails, decrypt=True)
    if operation == "xor_key":
        raw_key = str(cfg.get("key") or "")
        key_fmt = str(cfg.get("key_format") or "hex").strip().lower()
        if key_fmt not in ("hex", "utf8"):
            raise ValueError("XOR key_format must be 'hex' or 'utf8'")
        key_bytes = parse_input_bytes(raw_key, key_fmt)
        if not key_bytes:
            raise ValueError("XOR key cannot be empty")
        if len(key_bytes) > _MAX_XOR_KEY_BYTES:
            raise ValueError(f"XOR key exceeds {_MAX_XOR_KEY_BYTES}-byte safety limit")
        return _safe_decode_bytes(repeating_key_xor(text.encode("utf-8"), key_bytes))
    if operation == "morse_decode":
        return morse_transform(text, decrypt=True)
    if operation == "morse_encode":
        return morse_transform(text, decrypt=False)
    if operation == "a1z26_decode":
        return _a1z26_decode(text)

    if operation == "binary_decode":
        return _binary_decode(text)
    if operation == "binary_encode":
        return " ".join(f"{b:08b}" for b in text.encode("utf-8"))

    if operation == "octal_decode":
        return _octal_decode(text)
    if operation == "octal_encode":
        return " ".join(f"{b:03o}" for b in text.encode("utf-8"))

    if operation == "decimal_decode":
        return _decimal_decode(text)
    if operation == "decimal_encode":
        return " ".join(str(b) for b in text.encode("utf-8"))

    if operation == "reverse_text":
        return text[::-1]
    if operation == "strip_whitespace":
        return re.sub(r"\s+", "", text)
    if operation == "regex_extract":
        pattern = str(cfg.get("pattern") or "")
        if not pattern or len(pattern) > _MAX_REGEX_EXTRACT_PATTERN_LEN:
            raise ValueError(f"Regex pattern must be 1..{_MAX_REGEX_EXTRACT_PATTERN_LEN} characters")
        compiled = validate_safe_flag_regex(pattern)
        matches: list[str] = []
        for match in compiled.finditer(text):
            matches.append(match.group(0))
            if len(matches) >= _MAX_REGEX_EXTRACT_MATCHES:
                break
        return "\n".join(matches)

    if operation in ("zlib_base64_decode", "gzip_base64_decode"):
        cleaned = re.sub(r"\s+", "", text)
        if not cleaned:
            raise ValueError("Empty compressed Base64 input")
        padded = cleaned + ("=" * ((4 - len(cleaned) % 4) % 4))
        raw = base64.b64decode(padded, validate=True)
        wbits = (16 + zlib.MAX_WBITS) if operation == "gzip_base64_decode" else zlib.MAX_WBITS
        return _safe_decode_bytes(_bounded_zlib_decompress(raw, wbits=wbits))
    if operation == "zlib_base64_encode":
        return base64.b64encode(zlib.compress(text.encode("utf-8"), level=6)).decode("ascii")
    if operation == "gzip_base64_encode":
        comp = zlib.compressobj(level=6, wbits=16 + zlib.MAX_WBITS)
        raw_gz = comp.compress(text.encode("utf-8")) + comp.flush()
        return base64.b64encode(raw_gz).decode("ascii")

    raise ValueError("Unhandled operation")


def run_recipe(text: str, steps: list[Any]) -> dict[str, Any]:
    """Execute a bounded chain of encoding/transform operations with step-by-step tracing."""
    if not text:
        raise ValueError("Recipe input text cannot be empty")
    if not steps:
        raise ValueError("Recipe must include at least one step")
    if len(steps) > _MAX_RECIPE_STEPS:
        raise ValueError(f"Recipe exceeds maximum of {_MAX_RECIPE_STEPS} steps")

    normalized_steps: list[tuple[str, dict[str, Any]]] = []
    for idx, raw_step in enumerate(steps, start=1):
        try:
            normalized_steps.append(normalize_step(raw_step))
        except ValueError as exc:
            raise ValueError(f"Step {idx}: {exc}") from exc

    cur = text
    trace: list[dict[str, Any]] = []
    any_truncated = False
    for idx, (step_op, step_params) in enumerate(normalized_steps, start=1):
        try:
            cur = apply_encoding_step(cur, step_op, step_params)
        except Exception as exc:
            err_truncated = len(cur) > _MAX_STEP_OUTPUT_CHARS
            bounded_err_out = cur[:_MAX_STEP_OUTPUT_CHARS]
            return {
                "success": False,
                "error": f"Step {idx} ({step_op}) failed: {exc}",
                "initial_length": len(text),
                "input_length": len(text),
                "output_length": len(bounded_err_out),
                "output_truncated": any_truncated or err_truncated,
                "final_output": bounded_err_out,
                "steps": trace,
                "explanation": "Sequential multi-layer encoding/transform pipeline executed in order.",
                "limitations": "Each step treats intermediate text using UTF-8 / Latin-1 fallback; arbitrary binary intermediates should be hex-encoded between stages.",
            }
        raw_len = len(cur)
        step_truncated = raw_len > _MAX_STEP_OUTPUT_CHARS
        if step_truncated:
            cur = cur[:_MAX_STEP_OUTPUT_CHARS]
            any_truncated = True
        trace.append(
            {
                "step_index": idx,
                "operation": step_op,
                "params": step_params,
                "output_preview": cur[:512],
                "length": len(cur),
                "full_length": raw_len,
                "preview_truncated": step_truncated or len(cur) > 512,
                "output_truncated": step_truncated,
                "entropy": shannon_entropy(cur),
            }
        )

    return {
        "success": True,
        "error": None,
        "initial_length": len(text),
        "input_length": len(text),
        "output_length": len(cur),
        "output_truncated": any_truncated,
        "final_output": cur,
        "steps": trace,
        "explanation": "Sequential multi-layer encoding/transform pipeline executed cleanly across all steps.",
        "limitations": (
            "Text transforms assume UTF-8 with Latin-1 fallback for raw byte outputs and enforce a "
            f"{_MAX_STEP_OUTPUT_CHARS}-char step cap and {_MAX_DECOMPRESS_BYTES}-byte decompression cap."
        ),
    }
