"""CTFForge FastAPI application factory, security middleware, and error envelope."""

from __future__ import annotations

import os
import secrets
import stat as stat_mod
import warnings
import time
import math
import threading
from collections.abc import Sequence
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app import local_operator
from app.deps import session_lookup_hash
from app.api.v1 import api_router
from app.config import PROJECT_ROOT, JobBackendType, Settings, get_settings
from app.core.crypto import VaultCipher
from app.core.logging import (
    _redact_string_with_patterns,
    _snapshot_redaction_state,
    configure_logging,
    reconcile_custom_flag_regexes,
)
from app.core.security import LoginRateLimiter, hash_session_token, verify_csrf_token
from app.db.base import Base, utc_now
from app.db.models import Challenge, SessionRecord, User
from app.db.session import build_engine, build_session_factory
from app.deps import AuthContext
from app.jobs.backend import JobEventBus, create_job_backend, reconcile_orphaned_jobs
from runner.executor import set_host_execution_policy

_UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_CSRF_EXEMPT_PATHS = frozenset({"/api/v1/auth/login"})
_SECURITY_HEADERS: dict[str, str] = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Content-Security-Policy": (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data: blob:; "
        "font-src 'self' data:; "
        "connect-src 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self'"
    ),
}


def _attach_security_headers(response: Any) -> Any:
    for header, value in _SECURITY_HEADERS.items():
        response.headers.setdefault(header, value)
    return response


def _enforce_tree_permissions_no_symlinks(root_dir: Path, uid: int) -> None:
    """Recursively enforce 0700 dirs and 0600 regular files without following symlinks."""
    try:
        root_st = os.lstat(root_dir)
    except OSError:
        return
    if stat_mod.S_ISLNK(root_st.st_mode) or not stat_mod.S_ISDIR(root_st.st_mode):
        return

    base_real = root_dir.resolve()
    if root_st.st_uid == uid:
        try:
            os.chmod(root_dir, 0o700)
        except OSError:
            pass

    stack: list[Path] = [root_dir]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                entries = list(it)
        except OSError:
            continue
        for entry in entries:
            try:
                est = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            if stat_mod.S_ISLNK(est.st_mode):
                continue
            ep = Path(entry.path)
            try:
                if not ep.resolve().is_relative_to(base_real):
                    continue
            except OSError:
                continue
            if stat_mod.S_ISDIR(est.st_mode):
                if est.st_uid == uid:
                    try:
                        os.chmod(ep, 0o700)
                    except OSError:
                        pass
                stack.append(ep)
            elif stat_mod.S_ISREG(est.st_mode):
                if est.st_uid == uid:
                    try:
                        os.chmod(ep, 0o600)
                    except OSError:
                        pass


def _enforce_private_permissions(settings: Settings) -> None:
    """Ensure local data directories, SQLite DB, and logs use restrictive owner-only modes."""
    uid = os.getuid()
    for d in (settings.storage_dir, settings.workdir_dir):
        if os.path.lexists(d):
            try:
                if stat_mod.S_ISLNK(os.lstat(d).st_mode):
                    continue
            except OSError:
                continue
        d.mkdir(mode=0o700, parents=True, exist_ok=True)

    dirs_to_lock: list[Path] = [settings.storage_dir, settings.workdir_dir]
    data_parent = settings.storage_dir.parent
    if data_parent.name == "data" or data_parent == PROJECT_ROOT / "data":
        try:
            pst = os.lstat(data_parent)
            if (
                not stat_mod.S_ISLNK(pst.st_mode)
                and stat_mod.S_ISDIR(pst.st_mode)
                and pst.st_uid == uid
            ):
                os.chmod(data_parent, 0o700)
        except OSError:
            pass
        dirs_to_lock.append(data_parent / "logs")

    for d in dirs_to_lock:
        _enforce_tree_permissions_no_symlinks(d, uid)

    if settings.database_url.startswith("sqlite:///") and not settings.database_url.endswith(":memory:"):
        db_file = Path(settings.database_url.removeprefix("sqlite:///"))
        for f in (db_file, Path(f"{db_file}-wal"), Path(f"{db_file}-shm")):
            try:
                fst = os.lstat(f)
            except OSError:
                continue
            if (
                not stat_mod.S_ISLNK(fst.st_mode)
                and stat_mod.S_ISREG(fst.st_mode)
                and fst.st_uid == uid
            ):
                try:
                    os.chmod(f, 0o600)
                except OSError:
                    pass


_SAFE_VALIDATION_CTX_KEYS = frozenset(
    {
        "min_length",
        "max_length",
        "gt",
        "ge",
        "lt",
        "le",
        "multiple_of",
        "max_digits",
        "decimal_places",
        "expected",
        "pattern",
    }
)
_SENSITIVE_LOC_FRAGMENTS = ("password", "secret", "token", "api_key", "apikey", "private_key", "fernet", "credential", "capability")


_MAX_VALIDATION_ERRORS = 50
_VALIDATION_BUDGET_SECONDS = 0.025


def _redact_and_cap_validation_text(
    raw_val: str, max_chars: int, *, deadline: float | None = None,
    state: tuple[Any, bool] | None = None,
) -> str:
    """Never echo fragments. Reject overlong or brace-bearing fields before substitution."""
    if (len(raw_val) > max_chars or "{" in raw_val or "}" in raw_val
            or (deadline is not None and time.monotonic() >= deadline)):
        return "Invalid value"
    patterns, degraded = state if state is not None else _snapshot_redaction_state()
    if degraded:
        return "Invalid value"
    safe = _redact_string_with_patterns(raw_val, patterns, degraded=False)
    if deadline is not None and time.monotonic() >= deadline:
        return "Invalid value"
    return safe.encode("utf-8", "replace").decode("utf-8")[:max_chars]


def _sanitize_validation_errors(errors: Sequence[Any]) -> list[dict[str, Any]]:
    """Bound total work, including every key and location from all errors."""
    deadline = time.monotonic() + _VALIDATION_BUDGET_SECONDS
    state = _snapshot_redaction_state()

    def clean(value: Any, size: int = 128) -> str:
        if not isinstance(value, str):
            return "Invalid value"
        return _redact_and_cap_validation_text(value, size, deadline=deadline, state=state)

    sanitized: list[dict[str, Any]] = []
    for raw in errors[:_MAX_VALIDATION_ERRORS]:
        if time.monotonic() >= deadline:
            sanitized.append({"type": "validation_error", "loc": [], "msg": "Invalid value"})
            break
        if not isinstance(raw, dict):
            continue
        raw_loc = raw.get("loc")
        loc: list[str | int] = []
        if isinstance(raw_loc, (list, tuple)):
            for part in raw_loc[:16]:
                if type(part) is int and part.bit_length() <= 53:
                    loc.append(part)
                else:
                    loc.append(clean(part))
        sensitive = any(frag in str(part).lower() for part in loc for frag in _SENSITIVE_LOC_FRAGMENTS)
        err_type = raw.get("type", "validation_error")
        entry: dict[str, Any] = {
            "type": clean(err_type) if isinstance(err_type, str) and len(err_type) <= 128 else "validation_error",
            "loc": loc,
            "msg": "Invalid value" if sensitive and err_type == "value_error" else clean(raw.get("msg"), 256),
        }
        raw_ctx = raw.get("ctx")
        if isinstance(raw_ctx, dict):
            safe_ctx: dict[str, str | int | float | bool] = {}
            for key in _SAFE_VALIDATION_CTX_KEYS:
                value = raw_ctx.get(key)
                if isinstance(value, str):
                    safe_ctx[key] = clean(value)
                elif isinstance(value, int) and value.bit_length() <= 53:
                    safe_ctx[key] = value
                elif isinstance(value, float) and math.isfinite(value):
                    safe_ctx[key] = value
            if safe_ctx:
                entry["ctx"] = safe_ctx
        sanitized.append(entry)
    return sanitized


def _status_to_code(status_code: int) -> str:
    mapping = {
        400: "bad_request",
        401: "unauthorized",
        403: "forbidden",
        404: "not_found",
        409: "conflict",
        413: "payload_too_large",
        415: "unsupported_media_type",
        422: "validation_error",
        429: "rate_limited",
    }
    return mapping.get(status_code, f"http_{status_code}")


def _is_assistant_path(path: str) -> bool:
    parts = path.split("/", 6)
    return len(parts) >= 6 and parts[:4] == ["", "api", "v1", "challenges"] and parts[5] == "assistant"


def _is_nostore_request_path(path: str) -> bool:
    if path == "/api/v1/scopes" or path.startswith("/api/v1/scopes/"):
        return True
    if path == "/api/v1/kb" or path.startswith("/api/v1/kb/"):
        return True
    if path == "/api/v1/auth" or path.startswith("/api/v1/auth/"):
        return True
    if path == "/api/v1/settings" or path.startswith("/api/v1/settings/"):
        return True
    if path == "/api/v1/reports/export-solved":
        return True
    if path.startswith("/api/v1/forensics"):
        return True
    parts = [p for p in path.split("/") if p]
    if len(parts) >= 5 and parts[:3] == ["api", "v1", "challenges"] and parts[4] in ("assistant", "scripts", "graph", "techniques"):
        return True
    if (
        len(parts) == 5
        and parts[0] == "api"
        and parts[1] == "v1"
        and parts[2] == "challenges"
        and parts[4] == "writeup"
    ):
        return True
    if (
        len(parts) == 6
        and parts[0] == "api"
        and parts[1] == "v1"
        and parts[2] == "challenges"
        and parts[4] == "report"
        and parts[5] == "export"
    ):
        return True
    if (
        len(parts) == 7
        and parts[0] == "api"
        and parts[1] == "v1"
        and parts[2] == "challenges"
        and parts[4] == "files"
        and parts[6] in ("hex", "download")
    ):
        return True
    if (
        len(parts) == 7
        and parts[0] == "api"
        and parts[1] == "v1"
        and parts[2] == "challenges"
        and parts[4] == "flags"
        and parts[6] == "reveal"
    ):
        return True
    if (
        len(parts) == 5
        and parts[0] == "api"
        and parts[1] == "v1"
        and parts[2] == "challenges"
        and parts[4] == "import-investigation"
    ):
        return True
    if parts[:3] == ["api", "v1", "crypto"]:
        return True
    return (
        len(parts) == 7
        and parts[0] == "api"
        and parts[1] == "v1"
        and parts[2] == "jobs"
        and parts[4] == "artifacts"
        and parts[6] == "download"
    )


def _error_response(
    status_code: int,
    message: str,
    *,
    code: str | None = None,
    details: Any = None,
    extra_headers: dict[str, str] | None = None,
    request_path: str = "",
) -> JSONResponse:
    resp = _attach_security_headers(
        JSONResponse(
            status_code=status_code,
            content={
                "error": {
                    "code": code or _status_to_code(status_code),
                    "message": message,
                    "details": details,
                }
            },
            headers=extra_headers,
        )
    )
    if _is_nostore_request_path(request_path):
        resp.headers["Cache-Control"] = "no-store"
    return resp


class _AssistantBodyLimit:
    """Buffer bounded assistant/profile/import/local-auth JSON/form bodies before route parsing."""

    default_limit = 2048
    structured_limit = 4096
    recipe_import_limit = 524_288
    investigation_import_limit = 2_097_152
    local_auth_limit = 512

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        method = scope["method"]
        path = scope["path"]
        is_local_auth = method == "POST" and path in (local_operator.PATH, local_operator.HANDOFF_PATH)
        is_legacy = (
            (method == "POST" and _is_assistant_path(path) and "/assistant/structured/" not in path)
            or (method == "PUT" and path == "/api/v1/settings/assistant/providers")
        )
        is_structured = (
            (method == "POST" and _is_assistant_path(path) and "/assistant/structured/" in path)
            or (method == "PUT" and path == "/api/v1/settings/assistant/profiles")
        )
        is_recipe_import = method == "POST" and path == "/api/v1/crypto/recipes/import"
        parts = [p for p in path.split("/") if p]
        is_investigation_import = (
            method == "POST"
            and len(parts) == 5
            and parts[0] == "api"
            and parts[1] == "v1"
            and parts[2] == "challenges"
            and parts[4] == "import-investigation"
        )
        if not (is_local_auth or is_legacy or is_structured or is_recipe_import or is_investigation_import):
            await self.app(scope, receive, send)
            return
        if is_local_auth:
            limit = self.local_auth_limit
        elif is_investigation_import:
            limit = self.investigation_import_limit
        elif is_recipe_import:
            limit = self.recipe_import_limit
        elif is_structured:
            limit = self.structured_limit
        else:
            limit = self.default_limit

        async def reject() -> None:
            response = _error_response(413, "Request body too large", request_path=path)
            await response(scope, receive, send)

        for name, value in scope["headers"]:
            if name == b"content-length":
                try:
                    declared_size = int(value)
                except ValueError:
                    declared_size = limit + 1
                if declared_size > limit:
                    await reject()
                    return

        body = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                response = _error_response(400, "Incomplete request body", request_path=path)
                await response(scope, receive, send)
                return
            chunk = message.get("body", b"")
            if len(chunk) > limit - len(body):
                await reject()
                return
            body.extend(chunk)
            if not message.get("more_body", False):
                break

        buffered: Message | None = {"type": "http.request", "body": bytes(body)}

        async def replay() -> Message:
            nonlocal buffered
            if buffered is None:
                return await receive()
            message, buffered = buffered, None
            return message

        await self.app(scope, replay, send)


def _normalize_origin(raw: str) -> str:
    parsed = urlsplit(raw.strip())
    if not parsed.scheme or not parsed.netloc:
        return ""
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"


def create_app(settings_override: Settings | None = None) -> FastAPI:
    """Create and configure the CTFForge FastAPI application."""
    settings = settings_override or get_settings()
    settings.validate_runtime_security()
    set_host_execution_policy(settings.allow_host_execution)

    logger = configure_logging()
    if not settings.auth_enabled:
        msg = (
            "Passwordless local mode enabled (CTFFORGE_AUTH_ENABLED=false); "
            "loopback single-user access only."
        )
        warnings.warn(msg, RuntimeWarning, stacklevel=2)
        logger.warning(msg)
    for warn_msg in settings.get_unsupported_runtime_warnings():
        warnings.warn(warn_msg, RuntimeWarning, stacklevel=2)
        logger.warning(warn_msg)
    _enforce_private_permissions(settings)

    engine = build_engine(settings.database_url)
    session_factory = build_session_factory(engine)
    vault_cipher = VaultCipher(settings.encryption_keys, settings.secret_key)
    rate_limiter = LoginRateLimiter(
        max_attempts=settings.login_rate_limit_attempts,
        window_seconds=settings.login_rate_limit_window_seconds,
    )

    lifespan_lock = threading.Lock()
    lifespan_users = 0

    def _startup(app_instance: FastAPI) -> None:
        ensure_started = getattr(app_instance.state.job_backend, "ensure_started", None)
        if callable(ensure_started):
            ensure_started()
        if settings.run_mode.value == "test":
            Base.metadata.create_all(bind=engine)
        if not settings.auth_enabled:
            with session_factory() as db:
                local_operator.resolve_or_bootstrap_local_operator(
                    db, settings.local_operator_username
                )
            if lifespan_users == 0:
                manager = getattr(app_instance.state, "local_bootstrap_manager", None)
                if manager is not None:
                    if getattr(manager, "_closed", False):
                        manager = local_operator.LocalBootstrapManager(
                            workdir_dir=settings.workdir_dir,
                            api_host=settings.api_host,
                            api_port=settings.api_port,
                        )
                        app_instance.state.local_bootstrap_manager = manager
                    manager.issue_startup_handoff(
                        ttl_seconds=settings.local_bootstrap_ttl_seconds
                    )
        else:
            local_operator.cleanup_local_bootstrap_artifacts(
                settings.workdir_dir, settings.api_port
            )
            try:
                with session_factory() as db:
                    revoked = local_operator.revoke_local_passwordless_sessions(db)
                    if revoked > 0:
                        logger.warning(
                            "Revoked %d prior local passwordless session(s) on startup", revoked
                        )
            except SQLAlchemyError as exc:
                if "no such table" not in str(exc).lower():
                    logger.warning("Failed to revoke prior local passwordless sessions on startup: %s", type(exc).__name__)
        try:
            with session_factory() as db:
                active_rows = db.execute(
                    select(
                        Challenge.id,
                        Challenge.flag_format_regex,
                        Challenge.created_by,
                        User.role == "admin",
                    )
                    .outerjoin(User, User.id == Challenge.created_by)
                    .where(
                        Challenge.status != "archived",
                        Challenge.flag_format_regex.is_not(None),
                    )
                    .order_by(Challenge.created_at.asc(), Challenge.id.asc())
                ).all()
                reconcile_custom_flag_regexes(active_rows)
        except SQLAlchemyError:
            pass
        if (
            settings.job_backend == JobBackendType.INLINE
            and not getattr(app_instance.state, "orphaned_jobs_reconciled", False)
        ):
            try:
                reconciled_jobs = reconcile_orphaned_jobs(
                    session_factory,
                    event_bus=app_instance.state.job_event_bus,
                )
                app_instance.state.orphaned_jobs_reconciled = True
                if reconciled_jobs > 0:
                    logger.warning("Reconciled %d orphaned job(s) on startup", reconciled_jobs)
            except SQLAlchemyError:
                pass

    @asynccontextmanager
    async def lifespan(app_instance: FastAPI):
        nonlocal lifespan_users
        with lifespan_lock:
            # Reconcile on each entry, but only the last owner may tear down
            # the shared worker and connection pool.
            _startup(app_instance)
            lifespan_users += 1
        try:
            yield
        finally:
            with lifespan_lock:
                lifespan_users -= 1
                if not lifespan_users:
                    try:
                        manager = getattr(app_instance.state, "local_bootstrap_manager", None)
                        if manager is not None:
                            manager.shutdown()
                    except Exception:
                        pass
                    try:
                        shutdown = getattr(app_instance.state.job_backend, "shutdown", None)
                        if callable(shutdown):
                            shutdown(wait=True)
                    finally:
                        app_instance.state.orphaned_jobs_reconciled = False
                        engine.dispose()

    app = FastAPI(
        title="CTFForge API",
        version="0.2.0",
        lifespan=lifespan,
        docs_url=None if settings.is_prod else "/docs",
        redoc_url=None if settings.is_prod else "/redoc",
        openapi_url=None if settings.is_prod else "/openapi.json",
    )

    app.state.settings = settings
    if not settings.auth_enabled:
        app.state.local_session_key = secrets.token_bytes(32)
        app.state.local_bootstrap_manager = local_operator.LocalBootstrapManager(
            workdir_dir=settings.workdir_dir,
            api_host=settings.api_host,
            api_port=settings.api_port,
        )
        app.include_router(local_operator.router)
    app.state.engine = engine
    app.state.session_factory = session_factory
    app.state.vault_cipher = vault_cipher
    app.state.login_rate_limiter = rate_limiter
    app.state.job_event_bus = JobEventBus()
    app.state.job_backend = create_job_backend(settings, session_factory, app.state.job_event_bus)
    app.state.orphaned_jobs_reconciled = False
    app.state.logger = logger

    allowed_origin_set = {_normalize_origin(o) for o in settings.allowed_origins if o}
    csrf_exempt_paths = (
        frozenset({local_operator.PATH, local_operator.HANDOFF_PATH})
        if not settings.auth_enabled
        else _CSRF_EXEMPT_PATHS
    )

    # Starlette runs later registrations first. Authenticate before reading the body.
    app.add_middleware(_AssistantBodyLimit)

    @app.middleware("http")
    async def security_and_csrf_middleware(request: Request, call_next: Any) -> Any:
        is_local_handoff = (
            not settings.auth_enabled
            and request.method.upper() == "POST"
            and request.url.path == local_operator.HANDOFF_PATH
        )
        if is_local_handoff:
            if not local_operator.local_handoff_request_allowed(request, settings):
                return _error_response(
                    status.HTTP_403_FORBIDDEN,
                    "Local handoff access required",
                    request_path=request.url.path,
                )
        else:
            if not settings.auth_enabled and not local_operator.local_request_allowed(request, settings):
                return _error_response(
                    status.HTTP_403_FORBIDDEN,
                    "Local loopback access required",
                    request_path=request.url.path,
                )
            if request.method.upper() in _UNSAFE_METHODS and request.url.path.startswith("/api/"):
                origin = request.headers.get("origin")
                referer = request.headers.get("referer")
                if origin is not None:
                    if _normalize_origin(origin) not in allowed_origin_set:
                        return _error_response(
                            status.HTTP_403_FORBIDDEN,
                            "Disallowed Origin header",
                            request_path=request.url.path,
                        )
                elif referer is not None:
                    if _normalize_origin(referer) not in allowed_origin_set:
                        return _error_response(
                            status.HTTP_403_FORBIDDEN,
                            "Disallowed Referer header",
                            request_path=request.url.path,
                        )

                if not settings.auth_enabled and request.url.path == "/api/v1/auth/login":
                    return _error_response(
                        status.HTTP_409_CONFLICT,
                        "Password login is disabled in local passwordless mode",
                        request_path=request.url.path,
                    )

                if request.url.path not in csrf_exempt_paths:
                    raw_cookie = request.cookies.get(settings.session_cookie_name)
                    if not raw_cookie:
                        return _error_response(
                            status.HTTP_401_UNAUTHORIZED,
                            "Authentication required",
                            request_path=request.url.path,
                        )

                    token_hash = session_lookup_hash(request, raw_cookie)
                    with session_factory() as db:
                        sess = db.scalar(
                            select(SessionRecord).where(SessionRecord.token_hash == token_hash)
                        )
                        if (
                            sess is None
                            or sess.revoked_at is not None
                            or sess.expires_at <= utc_now()
                        ):
                            return _error_response(
                                status.HTTP_401_UNAUTHORIZED,
                                "Invalid or expired session",
                                request_path=request.url.path,
                            )
                        user = db.get(User, sess.user_id)
                        if user is None or not user.is_active:
                            return _error_response(
                                status.HTTP_401_UNAUTHORIZED,
                                "Account is inactive or unavailable",
                                request_path=request.url.path,
                            )
                        provided_csrf = request.headers.get("x-csrf-token", "")
                        if not verify_csrf_token(
                            provided_csrf,
                            str(sess.id),
                            sess.csrf_salt,
                            settings.secret_key,
                        ):
                            return _error_response(
                                status.HTTP_403_FORBIDDEN,
                                "Missing or invalid CSRF token",
                                code="csrf_invalid",
                                request_path=request.url.path,
                            )
                        request.state.auth_context = AuthContext(user=user, session=sess)

        response = await call_next(request)
        if _is_nostore_request_path(request.url.path):
            response.headers["Cache-Control"] = "no-store"
        return _attach_security_headers(response)

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.allowed_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type", "X-CSRF-Token", "X-Expected-Actor"],
    )

    @app.exception_handler(StarletteHTTPException)
    async def http_exception_handler(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        hdrs = dict(exc.headers) if exc.headers else None
        return _error_response(
            exc.status_code,
            str(exc.detail),
            extra_headers=hdrs,
            request_path=request.url.path,
        )

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        safe_details = (
            None
            if request.url.path.startswith(
                (
                    "/api/v1/forensics",
                    "/api/v1/scopes",
                    "/api/v1/settings/assistant",
                    "/api/v1/auth/local-session",
                    "/api/v1/crypto/recipes/import",
                )
            )
            or "/assistant/" in request.url.path
            or request.url.path.endswith("/import-investigation")
            else await run_in_threadpool(_sanitize_validation_errors, exc.errors())
        )
        return _error_response(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            "Request validation failed",
            code="validation_error",
            details=safe_details,
            request_path=request.url.path,
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        logger.exception("Unhandled application error: %s", exc)
        return _error_response(
            status.HTTP_500_INTERNAL_SERVER_ERROR,
            "Internal server error",
            code="internal_error",
            request_path=request.url.path,
        )

    app.include_router(api_router)

    dist_dir = PROJECT_ROOT / "frontend" / "dist"
    if dist_dir.is_dir():
        assets_dir = dist_dir / "assets"
        if assets_dir.is_dir():
            app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

        index_html = dist_dir / "index.html"

        @app.get("/{full_path:path}", include_in_schema=False)
        def serve_spa(full_path: str) -> Any:
            if full_path.startswith("api/"):
                return _error_response(status.HTTP_404_NOT_FOUND, "API route not found")
            candidate = (dist_dir / full_path).resolve()
            if (
                full_path
                and candidate.is_file()
                and candidate.is_relative_to(dist_dir.resolve())
            ):
                return FileResponse(candidate)
            if index_html.is_file():
                return FileResponse(index_html)
            return _error_response(status.HTTP_404_NOT_FOUND, "Frontend bundle not built")

    return app


def get_asgi_app() -> FastAPI:
    """Lazy ASGI entrypoint for uvicorn --factory."""
    return create_app()
