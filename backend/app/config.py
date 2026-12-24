"""Application configuration and fail-closed security validation."""

from __future__ import annotations

import os
import sys
from collections.abc import Mapping
from enum import StrEnum
from functools import lru_cache
from pathlib import Path
from typing import Annotated
from urllib.parse import urlsplit

from cryptography.fernet import Fernet
from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DATA_DIR = PROJECT_ROOT / "data"


class RunMode(StrEnum):
    TEST = "test"
    DEV_LOCAL = "dev-local"
    DEV_DOCKER = "dev-docker"
    PROD = "prod"


class JobBackendType(StrEnum):
    INLINE = "inline"
    RQ = "rq"


_PLACEHOLDER_PREFIXES = ("change_me", "placeholder", "example", "replace_me")


def _is_placeholder(val: str) -> bool:
    low = val.strip().lower()
    return not low or any(low.startswith(p) or p in low for p in _PLACEHOLDER_PREFIXES)


def _is_loopback_origin(raw: str, *, allow_testserver: bool = False) -> bool:
    """Return True only if raw is an explicit http loopback origin with no wildcards."""
    trimmed = raw.strip()
    if not trimmed or "*" in trimmed:
        return False
    parsed = urlsplit(trimmed)
    if parsed.scheme != "http" or parsed.username is not None or parsed.password is not None:
        return False
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        return False
    try:
        port = parsed.port
    except ValueError:
        return False
    hostname = (parsed.hostname or "").lower()
    if allow_testserver and hostname == "testserver":
        return True
    if hostname not in {"127.0.0.1", "localhost", "::1"}:
        return False
    return port is not None


class Settings(BaseSettings):
    """Typed CTFForge configuration loaded from environment and .env."""

    model_config = SettingsConfigDict(
        env_prefix="CTFFORGE_",
        env_file=str(PROJECT_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    run_mode: RunMode = RunMode.DEV_LOCAL
    debug: bool = False
    auth_enabled: bool = True
    local_operator_username: str = "admin"
    allow_host_execution: bool = False

    secret_key: str = ""
    encryption_keys: Annotated[list[str], NoDecode] = Field(default_factory=list)

    database_url: str = f"sqlite:///{DEFAULT_DATA_DIR / 'ctfforge.db'}"
    redis_url: str = "redis://127.0.0.1:6379/0"
    job_backend: JobBackendType = JobBackendType.INLINE

    storage_dir: Path = DEFAULT_DATA_DIR / "blobs"
    workdir_dir: Path = DEFAULT_DATA_DIR / "work"
    max_file_size_bytes: int = 50 * 1024 * 1024
    max_challenge_size_bytes: int = 200 * 1024 * 1024

    api_host: str = "127.0.0.1"
    api_port: int = 8080
    ui_port: int = 5174
    allowed_origins: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: [
            "http://127.0.0.1:5174",
            "http://localhost:5174",
            "http://127.0.0.1:8080",
            "http://localhost:8080",
        ]
    )

    session_cookie_name: str = "ctfforge_session"
    session_ttl_hours: int = 24
    local_bootstrap_ttl_seconds: int = Field(default=120, ge=5, le=300)
    local_reconnect_ttl_seconds: int = Field(default=300, ge=5, le=600)
    cookie_secure: bool = False
    login_rate_limit_attempts: int = 5
    login_rate_limit_window_seconds: int = 60

    @field_validator("encryption_keys", mode="before")
    @classmethod
    def _parse_encryption_keys(cls, value: object) -> list[str]:
        if value is None or value == "":
            return []
        if isinstance(value, str):
            return [item.strip() for item in value.split(",") if item.strip()]
        if isinstance(value, list):
            return [str(item).strip() for item in value if str(item).strip()]
        raise ValueError("CTFFORGE_ENCRYPTION_KEYS must be a comma-separated string or list")

    @field_validator("allowed_origins", mode="before")
    @classmethod
    def _parse_allowed_origins(cls, value: object) -> list[str]:
        if isinstance(value, str):
            return [item.strip() for item in value.split(",") if item.strip()]
        if isinstance(value, list):
            return [str(item).strip() for item in value if str(item).strip()]
        raise ValueError("CTFFORGE_ALLOWED_ORIGINS must be a comma-separated string or list")

    def validate_runtime_security(self) -> None:
        """Enforce mandatory security invariants, failing closed in production."""
        if _is_placeholder(self.secret_key) or len(self.secret_key) < 32:
            raise ValueError(
                "CTFFORGE_SECRET_KEY must be set to a random >=32 character secret"
            )

        if not self.encryption_keys:
            raise ValueError("CTFFORGE_ENCRYPTION_KEYS must include at least one valid Fernet key")
        for key in self.encryption_keys:
            if _is_placeholder(key):
                raise ValueError("CTFFORGE_ENCRYPTION_KEYS contains a placeholder value")
            try:
                Fernet(key.encode("ascii"))
            except Exception as exc:
                raise ValueError("CTFFORGE_ENCRYPTION_KEYS contains an invalid Fernet key") from exc

        if self.run_mode == RunMode.PROD:
            if self.debug:
                raise ValueError("Production mode refuses to start with DEBUG enabled")
            if self.allow_host_execution:
                raise ValueError("Production mode refuses to start with host execution enabled")
            if not self.auth_enabled:
                raise ValueError("Production mode refuses to start with authentication disabled")
            if not self.cookie_secure:
                raise ValueError("Production mode requires CTFFORGE_COOKIE_SECURE=true")
            if self.database_url.startswith("sqlite"):
                raise ValueError("Production mode requires PostgreSQL rather than SQLite")

        if not self.auth_enabled:
            allow_testserver = self.run_mode == RunMode.TEST
            origins_ok = bool(self.allowed_origins) and all(
                _is_loopback_origin(origin, allow_testserver=allow_testserver)
                for origin in self.allowed_origins
            )
            if (
                self.run_mode not in (RunMode.DEV_LOCAL, RunMode.TEST)
                or self.job_backend != JobBackendType.INLINE
                or not self.database_url.startswith("sqlite://")
                or self.api_host.strip().lower() not in ("127.0.0.1", "::1", "localhost")
                or not origins_ok
                or self.cookie_secure
                or self.debug
                or self.get_unsupported_runtime_warnings()
            ):
                raise ValueError(
                    "Passwordless local mode requires dev-local/test mode, single-worker "
                    "loopback host/origins, SQLite, and InlineJobBackend"
                )

    @property
    def is_prod(self) -> bool:
        return self.run_mode == RunMode.PROD

    def get_unsupported_runtime_warnings(
        self,
        *,
        argv: list[str] | None = None,
        environ: Mapping[str, str] | None = None,
    ) -> list[str]:
        return detect_unsupported_runtime_warnings(self, argv=argv, environ=environ)


_SERVER_MODULE_NAMES = ("uvicorn", "gunicorn")
_SERVER_BIN_NAMES = ("uvicorn", "uvicorn.exe", "gunicorn", "gunicorn.exe")
_PYTHON_VALUE_FLAGS = frozenset({"-c", "-W", "-X"})


def _is_multiworker_server_argv(args: list[str]) -> bool:
    """Return True if argv launches Uvicorn or Gunicorn directly or via ``python -m`` / ``__main__.py``."""
    if not args:
        return False
    p0 = Path(args[0])
    name0 = p0.name.lower()
    parent0 = p0.parent.name.lower()

    if name0 in _SERVER_BIN_NAMES or name0.startswith(("uvicorn-", "gunicorn-")):
        return True
    if name0 == "__main__.py" and parent0 in _SERVER_MODULE_NAMES:
        return True
    if name0.startswith(("python", "pypy")):
        idx = 1
        while idx < len(args):
            tok = args[idx]
            if tok == "--":
                break
            if tok == "-m" and idx + 1 < len(args):
                mod = args[idx + 1].strip().lower()
                return mod in _SERVER_MODULE_NAMES or mod.startswith(("uvicorn.", "gunicorn."))
            if tok.startswith("-m") and len(tok) > 2:
                mod = tok[2:].strip().lower()
                return mod in _SERVER_MODULE_NAMES or mod.startswith(("uvicorn.", "gunicorn."))
            if tok in _PYTHON_VALUE_FLAGS:
                idx += 2
                continue
            if tok.startswith("-"):
                idx += 1
                continue
            break
    return False


def detect_unsupported_runtime_warnings(
    settings: Settings,
    *,
    argv: list[str] | None = None,
    environ: Mapping[str, str] | None = None,
) -> list[str]:
    """Detect explicitly unsupported multi-worker or RQ configurations at startup.

    Note: Checks ``CTFFORGE_JOB_BACKEND``, ``WEB_CONCURRENCY``/``UVICORN_WORKERS``,
    and CLI ``--workers`` / ``-w`` flags (for direct, ``python -m``, and ``__main__.py`` invocations);
    programmatic ``uvicorn.run(workers=N)`` or external multi-process supervisors cannot
    always be detected from worker init alone.
    """
    out: list[str] = []
    if settings.job_backend == JobBackendType.RQ:
        out.append(
            "Unsupported runtime configuration: CTFFORGE_JOB_BACKEND=rq selected. "
            "External RQ workers do not share process-local custom flag regex registrations, "
            "per-user quotas, live SSE JobEventBus queues, or mid-flight job cancellation polling. "
            "Only single-process InlineJobBackend mode is currently verified."
        )

    env = environ if environ is not None else os.environ
    multi_env = False
    for var_name in ("WEB_CONCURRENCY", "UVICORN_WORKERS"):
        raw_val = env.get(var_name)
        if raw_val is not None and raw_val.strip():
            try:
                if int(raw_val.strip()) > 1:
                    multi_env = True
            except ValueError:
                multi_env = True
    if multi_env:
        out.append(
            "Unsupported runtime configuration: multi-worker environment variable "
            "(WEB_CONCURRENCY/UVICORN_WORKERS > 1) detected. Process-local custom flag regex "
            "registry, per-user quotas, and JobEventBus SSE queues are not synchronized across workers."
        )

    args = argv if argv is not None else sys.argv
    multi_cli = False
    check_short_w = _is_multiworker_server_argv(args)
    for idx, token in enumerate(args):
        if token == "--":
            break
        if token.startswith("--workers="):
            raw_n = token.split("=", 1)[1].strip()
            if not raw_n.isdigit() or int(raw_n) > 1:
                multi_cli = True
        elif token == "--workers" and idx + 1 < len(args):
            raw_n = args[idx + 1].strip()
            if not raw_n.isdigit() or int(raw_n) > 1:
                multi_cli = True
        elif check_short_w and token == "-w" and idx + 1 < len(args):
            raw_n = args[idx + 1].strip()
            if not raw_n.isdigit() or int(raw_n) > 1:
                multi_cli = True
        elif check_short_w and token.startswith("-w="):
            raw_n = token.split("=", 1)[1].strip()
            if not raw_n.isdigit() or int(raw_n) > 1:
                multi_cli = True
        elif check_short_w and token.startswith("-w") and len(token) > 2:
            raw_n = token[2:].strip()
            if raw_n.isdigit() and int(raw_n) > 1:
                multi_cli = True
    if multi_cli:
        out.append(
            "Unsupported runtime configuration: multi-worker CLI flag ('--workers' / '-w' > 1) detected. "
            "Process-local custom flag regex registry, per-user quotas, and JobEventBus SSE "
            "queues are not synchronized across multiple Uvicorn worker processes."
        )

    return out


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached runtime settings."""
    return Settings()
