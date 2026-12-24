"""Password hashing (Argon2id) and MultiFernet encryption at rest."""

from __future__ import annotations

import hashlib
import hmac
import re

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from cryptography.fernet import Fernet, MultiFernet

_PASSWORD_HASHER = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=2,
    hash_len=32,
    salt_len=16,
)

# Precomputed Argon2id dummy hash with identical parameters so nonexistent, inactive,
# and locked-account login attempts perform equivalent memory-hard KDF work (QA-A-05).
_DUMMY_PASSWORD_HASH: str = _PASSWORD_HASHER.hash(
    "__ctfforge_dummy_constant_time_sentinel__"
)

_FLAG_PREFIX_RE = re.compile(r"^([A-Za-z0-9_\-]{1,32})\{.*\}$")
_CANONICAL_DEFAULT_FLAG_PREFIXES: frozenset[str] = frozenset(
    {"ctf", "flag", "htb", "thm", "picoctf", "21f", "ductf", "csaw", "uiuctf"}
)


def hash_password(plaintext: str) -> str:
    """Hash a password with Argon2id."""
    if not plaintext or len(plaintext) < 8:
        raise ValueError("Password must be at least 8 characters long")
    return _PASSWORD_HASHER.hash(plaintext)


def verify_password(plaintext: str, password_hash: str) -> bool:
    """Verify a password against a stored Argon2id hash."""
    if not plaintext or not password_hash:
        return False
    try:
        return _PASSWORD_HASHER.verify(password_hash, plaintext)
    except (VerifyMismatchError, InvalidHashError):
        return False


def verify_password_constant_time(plaintext: str, password_hash: str | None) -> bool:
    """Always execute a full Argon2id KDF pass to prevent username/account-state timing oracles."""
    candidate_input = plaintext if plaintext else ""
    has_real_hash = bool(password_hash)
    target_hash = password_hash if has_real_hash else _DUMMY_PASSWORD_HASH
    assert target_hash is not None
    try:
        verified = _PASSWORD_HASHER.verify(target_hash, candidate_input)
    except VerifyMismatchError:
        return False
    except InvalidHashError:
        try:
            _PASSWORD_HASHER.verify(_DUMMY_PASSWORD_HASH, candidate_input)
        except (VerifyMismatchError, InvalidHashError):
            pass
        return False
    return bool(has_real_hash and plaintext and verified)


def needs_password_rehash(password_hash: str) -> bool:
    """Return True if stored Argon2id parameters differ from current defaults."""
    return _PASSWORD_HASHER.check_needs_rehash(password_hash)


class VaultCipher:
    """Encrypt and decrypt secrets/flags at rest with MultiFernet rotation."""

    def __init__(self, fernet_keys: list[str], hmac_secret: str) -> None:
        if not fernet_keys:
            raise ValueError("At least one Fernet encryption key is required")
        self._multi = MultiFernet([Fernet(k.encode("ascii")) for k in fernet_keys])
        self._hmac_key = hmac_secret.encode("utf-8")

    def encrypt(self, plaintext: str) -> str:
        """Encrypt UTF-8 plaintext into a Fernet token string."""
        return self._multi.encrypt(plaintext.encode("utf-8")).decode("ascii")

    def decrypt(self, ciphertext: str) -> str:
        """Decrypt a MultiFernet token back into UTF-8 plaintext."""
        return self._multi.decrypt(ciphertext.encode("ascii")).decode("utf-8")

    def rotate(self, ciphertext: str) -> str:
        """Re-encrypt an older-key ciphertext under the primary key."""
        return self._multi.rotate(ciphertext.encode("ascii")).decode("ascii")

    def compute_hmac(self, value: str) -> str:
        """Compute deterministic keyed HMAC-SHA256 for duplicate checks without storing plaintext."""
        return hmac.new(self._hmac_key, value.encode("utf-8"), hashlib.sha256).hexdigest()


def mask_flag(
    flag_value: str,
    *,
    allowed_prefixes: frozenset[str] | tuple[str, ...] = (),
) -> str:
    """Mask a flag for default API list responses, preserving only canonical/verified literal prefixes."""
    match = _FLAG_PREFIX_RE.match(flag_value.strip())
    if match:
        prefix = match.group(1)
        lower_prefix = prefix.lower()
        if lower_prefix in _CANONICAL_DEFAULT_FLAG_PREFIXES or (
            allowed_prefixes and lower_prefix in {p.lower() for p in allowed_prefixes}
        ):
            return f"{prefix}{{***REDACTED***}}"
    return "***REDACTED***"
