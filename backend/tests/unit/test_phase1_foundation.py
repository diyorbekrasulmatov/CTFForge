"""Unit tests for Phase 1 foundation primitives: crypto, settings guards, logging redaction."""

from __future__ import annotations

import logging
import secrets

import pytest
from cryptography.fernet import Fernet

from app.config import RunMode, Settings
from app.core.crypto import (
    VaultCipher,
    hash_password,
    mask_flag,
    verify_password,
)
from app.core.logging import JsonFormatter, scrub_sensitive_data


def test_argon2id_hash_and_verify() -> None:
    hashed = hash_password("StrongPass123!")
    assert hashed.startswith("$argon2id$")
    assert verify_password("StrongPass123!", hashed) is True
    assert verify_password("WrongPass123!", hashed) is False


def test_multifernet_encryption_and_key_rotation() -> None:
    old_key = Fernet.generate_key().decode("ascii")
    new_key = Fernet.generate_key().decode("ascii")
    secret = secrets.token_urlsafe(48)

    old_cipher = VaultCipher([old_key], secret)
    token = old_cipher.encrypt("CTF{secret_flag_value}")
    assert "secret_flag_value" not in token

    rotated_cipher = VaultCipher([new_key, old_key], secret)
    assert rotated_cipher.decrypt(token) == "CTF{secret_flag_value}"

    reencrypted = rotated_cipher.rotate(token)
    new_only = VaultCipher([new_key], secret)
    assert new_only.decrypt(reencrypted) == "CTF{secret_flag_value}"


def test_flag_masking() -> None:
    assert mask_flag("CTF{test_secret}") == "CTF{***REDACTED***}"
    assert mask_flag("plain_secret") == "***REDACTED***"


def test_production_fail_closed_guards() -> None:
    valid_key = Fernet.generate_key().decode("ascii")
    valid_secret = secrets.token_urlsafe(48)

    # Placeholder secret fails
    with pytest.raises(ValueError):
        Settings(
            run_mode=RunMode.PROD,
            secret_key="CHANGE_ME_placeholder_secret",
            encryption_keys=[valid_key],
            database_url="postgresql+psycopg://u:p@localhost:5432/db",
            debug=False,
            allow_host_execution=False,
            auth_enabled=True,
            cookie_secure=True,
        ).validate_runtime_security()

    # DEBUG=true fails in prod
    with pytest.raises(ValueError, match="DEBUG"):
        Settings(
            run_mode=RunMode.PROD,
            secret_key=valid_secret,
            encryption_keys=[valid_key],
            database_url="postgresql+psycopg://u:p@localhost:5432/db",
            debug=True,
            allow_host_execution=False,
            auth_enabled=True,
            cookie_secure=True,
        ).validate_runtime_security()

    # allow_host_execution=true fails in prod
    with pytest.raises(ValueError, match="host execution"):
        Settings(
            run_mode=RunMode.PROD,
            secret_key=valid_secret,
            encryption_keys=[valid_key],
            database_url="postgresql+psycopg://u:p@localhost:5432/db",
            debug=False,
            allow_host_execution=True,
            auth_enabled=True,
            cookie_secure=True,
        ).validate_runtime_security()

    # auth_enabled=false fails in prod
    with pytest.raises(ValueError, match="authentication"):
        Settings(
            run_mode=RunMode.PROD,
            secret_key=valid_secret,
            encryption_keys=[valid_key],
            database_url="postgresql+psycopg://u:p@localhost:5432/db",
            debug=False,
            allow_host_execution=False,
            auth_enabled=False,
            cookie_secure=True,
        ).validate_runtime_security()

    # Valid prod config passes
    Settings(
        run_mode=RunMode.PROD,
        secret_key=valid_secret,
        encryption_keys=[valid_key],
        database_url="postgresql+psycopg://u:p@localhost:5432/db",
        debug=False,
        allow_host_execution=False,
        auth_enabled=True,
        cookie_secure=True,
    ).validate_runtime_security()


def test_logging_scrubs_secrets() -> None:
    scrubbed = scrub_sensitive_data(
        {"username": "admin", "password": "pw", "api_key": "sk-123", "nested": {"flag": "CTF{x}"}}
    )
    assert scrubbed["username"] == "admin"
    assert scrubbed["password"] == "[REDACTED]"
    assert scrubbed["api_key"] == "[REDACTED]"
    assert scrubbed["nested"]["flag"] == "[REDACTED]"

    fmt = JsonFormatter()
    rec = logging.LogRecord(
        "ctfforge", logging.INFO, __file__, 1, "Auth Bearer supersecret123", (), None
    )
    formatted = fmt.format(rec)
    assert "supersecret123" not in formatted
    assert "[REDACTED]" in formatted
