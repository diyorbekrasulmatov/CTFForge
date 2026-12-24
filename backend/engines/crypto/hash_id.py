"""Hash format identification and local cryptographic digest calculation."""

from __future__ import annotations

import hashlib
import re
from typing import Any

_HASH_RULES: tuple[dict[str, Any], ...] = (
    {
        "pattern": re.compile(r"^\$argon2(id|i|d)\$v=\d+\$m=\d+,t=\d+,p=\d+\$.+"),
        "algorithm": "Argon2 (argon2id / argon2i / argon2d)",
        "confidence": "high",
        "bit_length": None,
        "hashcat_mode": "N/A (memory-hard KDF)",
        "john_format": "argon2",
        "notes": "Modern memory-hard password KDF with explicit parameters and salt.",
    },
    {
        "pattern": re.compile(r"^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$"),
        "algorithm": "bcrypt",
        "confidence": "high",
        "bit_length": 184,
        "hashcat_mode": "3200",
        "john_format": "bcrypt",
        "notes": "Blowfish-based adaptive password hash with 22-char salt + 31-char checksum.",
    },
    {
        "pattern": re.compile(r"^\$6\$(rounds=\d+\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{86}$"),
        "algorithm": "SHA-512 Crypt ($6$ / Unix crypt)",
        "confidence": "high",
        "bit_length": 512,
        "hashcat_mode": "1800",
        "john_format": "sha512crypt",
        "notes": "Standard Linux /etc/shadow SHA-512 crypt format.",
    },
    {
        "pattern": re.compile(r"^\$5\$(rounds=\d+\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{43}$"),
        "algorithm": "SHA-256 Crypt ($5$ / Unix crypt)",
        "confidence": "high",
        "bit_length": 256,
        "hashcat_mode": "7400",
        "john_format": "sha256crypt",
        "notes": "Unix SHA-256 crypt format.",
    },
    {
        "pattern": re.compile(r"^\$1\$[./A-Za-z0-9]{1,8}\$[./A-Za-z0-9]{22}$"),
        "algorithm": "MD5 Crypt ($1$)",
        "confidence": "high",
        "bit_length": 128,
        "hashcat_mode": "500",
        "john_format": "md5crypt",
        "notes": "Legacy FreeBSD/Linux MD5 crypt password hash.",
    },
    {
        "pattern": re.compile(r"^pbkdf2_sha256\$\d+\$[^$]+\$[A-Za-z0-9+/=]{43,44}$"),
        "algorithm": "Django PBKDF2-SHA256",
        "confidence": "high",
        "bit_length": 256,
        "hashcat_mode": "10000",
        "john_format": "django",
        "notes": "Django default PBKDF2-HMAC-SHA256 password string.",
    },
)

_HEX_LENGTH_CANDIDATES: dict[int, list[dict[str, Any]]] = {
    8: [
        {"algorithm": "CRC32 / Adler-32", "confidence": "ambiguous", "bit_length": 32, "hashcat_mode": "11500", "john_format": "crc32", "notes": "Non-cryptographic 32-bit checksum; ambiguous without format context."},
    ],
    16: [
        {"algorithm": "MySQL 3.23 (old) / Half-MD5", "confidence": "ambiguous", "bit_length": 64, "hashcat_mode": "200 / 5100", "john_format": "mysql", "notes": "16-hex digest; could be truncated hash or legacy MySQL."},
    ],
    32: [
        {"algorithm": "MD5", "confidence": "medium", "bit_length": 128, "hashcat_mode": "0", "john_format": "Raw-MD5", "notes": "Most common 128-bit digest in CTFs (broken for collisions)."},
        {"algorithm": "NTLM (MD4 of UTF-16LE)", "confidence": "ambiguous", "bit_length": 128, "hashcat_mode": "1000", "john_format": "NT", "notes": "Indistinguishable from raw MD5 by format alone."},
        {"algorithm": "MD4", "confidence": "ambiguous", "bit_length": 128, "hashcat_mode": "900", "john_format": "Raw-MD4", "notes": "Obsolete 128-bit digest sharing MD5 length."},
    ],
    40: [
        {"algorithm": "SHA-1", "confidence": "medium", "bit_length": 160, "hashcat_mode": "100", "john_format": "Raw-SHA1", "notes": "Standard 160-bit SHA-1 digest (collision attacks exist)."},
        {"algorithm": "RIPEMD-160", "confidence": "ambiguous", "bit_length": 160, "hashcat_mode": "6000", "john_format": "ripemd-160", "notes": "Same 160-bit hex width as SHA-1."},
        {"algorithm": "MySQL4.1/5.x (sha1(sha1(pw)))", "confidence": "ambiguous", "bit_length": 160, "hashcat_mode": "300", "john_format": "mysql-sha1", "notes": "Often prefixed with '*' in MySQL dumps."},
    ],
    56: [
        {"algorithm": "SHA-224 / SHA3-224", "confidence": "medium", "bit_length": 224, "hashcat_mode": "1300 / 17300", "john_format": "Raw-SHA224", "notes": "Truncated 224-bit SHA-2 or SHA-3 digest."},
    ],
    64: [
        {"algorithm": "SHA-256", "confidence": "medium", "bit_length": 256, "hashcat_mode": "1400", "john_format": "Raw-SHA256", "notes": "Most common 256-bit digest."},
        {"algorithm": "SHA3-256", "confidence": "ambiguous", "bit_length": 256, "hashcat_mode": "17400", "john_format": "Raw-SHA3", "notes": "Indistinguishable from SHA-256 by format alone."},
        {"algorithm": "BLAKE2s-256", "confidence": "ambiguous", "bit_length": 256, "hashcat_mode": "600", "john_format": "blake2", "notes": "256-bit BLAKE2s digest."},
    ],
    96: [
        {"algorithm": "SHA-384 / SHA3-384", "confidence": "medium", "bit_length": 384, "hashcat_mode": "10800 / 17500", "john_format": "Raw-SHA384", "notes": "384-bit digest."},
    ],
    128: [
        {"algorithm": "SHA-512", "confidence": "medium", "bit_length": 512, "hashcat_mode": "1700", "john_format": "Raw-SHA512", "notes": "Standard 512-bit SHA-2 digest."},
        {"algorithm": "SHA3-512 / BLAKE2b-512", "confidence": "ambiguous", "bit_length": 512, "hashcat_mode": "17600 / 600", "john_format": "Raw-SHA3 / blake2", "notes": "Shares 128-hex length with SHA-512."},
    ],
}


def identify_hash(candidate: str) -> list[dict[str, Any]]:
    """Identify possible hash algorithms for a hash string with ambiguity notes."""
    cleaned = candidate.strip()
    if not cleaned:
        return []

    matches: list[dict[str, Any]] = []
    for rule in _HASH_RULES:
        if rule["pattern"].match(cleaned):
            matches.append(
                {
                    "algorithm": rule["algorithm"],
                    "confidence": rule["confidence"],
                    "bit_length": rule["bit_length"],
                    "hashcat_mode": rule["hashcat_mode"],
                    "john_format": rule["john_format"],
                    "notes": rule["notes"],
                }
            )

    hex_body = cleaned[1:] if cleaned.startswith("*") and len(cleaned) == 41 else cleaned
    if re.fullmatch(r"[0-9a-fA-F]+", hex_body):
        for item in _HEX_LENGTH_CANDIDATES.get(len(hex_body), []):
            matches.append(dict(item))

    if not matches:
        matches.append(
            {
                "algorithm": "Unrecognized / Custom Salted Format",
                "confidence": "low",
                "bit_length": len(cleaned) * 4 if re.fullmatch(r"[0-9a-fA-F]+", cleaned) else None,
                "hashcat_mode": None,
                "john_format": None,
                "notes": "Does not match standard raw hex or modular crypt ($id$...) patterns; may be Base64-encoded or custom salted.",
            }
        )
    return matches


def compute_digests(text: str) -> dict[str, str]:
    """Compute common cryptographic digests of UTF-8 text."""
    raw = text.encode("utf-8")
    return {
        "md5": hashlib.md5(raw, usedforsecurity=False).hexdigest(),
        "sha1": hashlib.sha1(raw, usedforsecurity=False).hexdigest(),
        "sha224": hashlib.sha224(raw).hexdigest(),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "sha384": hashlib.sha384(raw).hexdigest(),
        "sha512": hashlib.sha512(raw).hexdigest(),
        "sha3_256": hashlib.sha3_256(raw).hexdigest(),
        "blake2b_256": hashlib.blake2b(raw, digest_size=32).hexdigest(),
    }


_ALLOWED_HASH_MODES: frozenset[str] = frozenset({"identify", "compute", "both"})


def analyze_hash_and_digests(text: str, mode: str = "both") -> dict[str, Any]:
    """Run hash format identification and/or local digest computation."""
    if not text:
        raise ValueError("Input text for hash analysis cannot be empty")
    m = mode.strip().lower()
    if m not in _ALLOWED_HASH_MODES:
        raise ValueError(f"Unsupported hash mode: {mode!r}. Allowed modes: both, compute, identify")
    identified = identify_hash(text) if m in ("identify", "both") else []
    digests = compute_digests(text) if m in ("compute", "both") else {}
    return {
        "mode": m,
        "input_length": len(text),
        "identified": identified,
        "digests": digests,
        "explanation": (
            "Matches prefixes and bit lengths to classify hash formats with confidence/ambiguity ratings, "
            "and computes deterministic digests over UTF-8 input."
        ),
        "limitations": (
            "Raw hexadecimal digests of identical length (e.g., MD5 vs NTLM, SHA-256 vs SHA3-256) are mathematically "
            "indistinguishable without domain context. Format identification does not crack hashes."
        ),
    }
