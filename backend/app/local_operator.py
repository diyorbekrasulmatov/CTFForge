"""Loopback auto-session bootstrap and strict single-user operator helpers.

Trust boundary: Passwordless local mode protects against remote hosts, DNS
rebinding, cross-site/cross-origin browser requests, sibling local-port web
apps (via Fetch Metadata), and unauthorized unprivileged processes lacking
file read access to the user's ``0700``/``0600`` workspace files. Any malicious
code running as the *same OS user* (``uid``) or ``root`` can read ``0600``
operator files, SQLite data, ``.env`` keys, and browser profiles directly and
remains out of scope for local passwordless isolation.
"""

from __future__ import annotations

import base64
import errno
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import stat as stat_mod
import threading
import time
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.responses import RedirectResponse
from sqlalchemy import delete, func, or_, select, update
from sqlalchemy.orm import Session

from app.config import RunMode, Settings
from app.core.crypto import hash_password
from app.core.security import derive_csrf_token, generate_session_token
from app.db.base import utc_now
from app.db.models import SessionRecord, User
from app.db.write import reserve_writer
from app.deps import get_db, session_lookup_hash
from app.schemas.auth import LoginResponse, UserResponse
from app.services.audit import log_audit

PATH = "/api/v1/auth/local-session"
HANDOFF_PATH = "/api/v1/auth/local-session/handoff"
LOCAL_BOOTSTRAP_DIR_NAME = "local_bootstrap"
PURPOSE_BOOTSTRAP = "local_bootstrap"
PURPOSE_RECONNECT = "local_reconnect"
LOCAL_SESSION_UA_PREFIX = "[local-passwordless] "
LOCAL_SESSION_MAX_TTL_SECONDS = 12 * 3600
HANDOFF_BASENAME_RE = re.compile(r"^launch-[0-9a-f]{12}-[0-9a-f]{12}\.html$")

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
_LOOPBACK_CLIENT_IPS = frozenset({"127.0.0.1", "::1"})
_HANDOFF_FETCH_SITES = frozenset({"none", "same-origin", "cross-site"})
_INLINE_HANDOFF_SCRIPT = 'document.getElementById("f").submit();'
_INLINE_HANDOFF_SCRIPT_SHA256 = base64.b64encode(
    hashlib.sha256(_INLINE_HANDOFF_SCRIPT.encode("ascii")).digest()
).decode("ascii")

router = APIRouter(tags=["auth"])


@dataclass
class _CapabilityEntry:
    digest: bytes
    purpose: str
    expires_at: float
    consumed: bool = False
    handoff_filename: str | None = None
    timer: threading.Timer | None = None


def _pointer_filename(api_port: int) -> str:
    return f"latest_handoff_{int(api_port)}.name"


def _format_loopback_origin(api_host: str, api_port: int) -> str:
    clean_host = api_host.strip().lower().strip("[]")
    authority_host = f"[{clean_host}]" if ":" in clean_host else clean_host
    return f"http://{authority_host}:{int(api_port)}"


def _ensure_private_parent_and_open_bootstrap_dir(workdir_dir: Path) -> int:
    """Open ``workdir_dir/local_bootstrap`` safely without following symlinks."""
    uid = os.getuid()
    workdir_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    open_flags = os.O_RDONLY | os.O_NOFOLLOW
    if hasattr(os, "O_DIRECTORY"):
        open_flags |= os.O_DIRECTORY

    work_fd = os.open(workdir_dir, open_flags)
    try:
        work_st = os.fstat(work_fd)
        if not stat_mod.S_ISDIR(work_st.st_mode) or work_st.st_uid != uid:
            raise RuntimeError("Invalid workdir_dir ownership or type for local bootstrap")
        os.fchmod(work_fd, 0o700)

        try:
            os.mkdir(LOCAL_BOOTSTRAP_DIR_NAME, 0o700, dir_fd=work_fd)
        except FileExistsError:
            pass

        boot_fd = os.open(LOCAL_BOOTSTRAP_DIR_NAME, open_flags, dir_fd=work_fd)
        try:
            boot_st = os.fstat(boot_fd)
            if not stat_mod.S_ISDIR(boot_st.st_mode) or boot_st.st_uid != uid:
                raise RuntimeError("Invalid local_bootstrap directory ownership or type")
            os.fchmod(boot_fd, 0o700)
            return boot_fd
        except Exception:
            try:
                os.close(boot_fd)
            except OSError:
                pass
            raise
    finally:
        os.close(work_fd)


def _safe_unlink_dir_entry(dir_fd: int, filename: str) -> None:
    try:
        os.unlink(filename, dir_fd=dir_fd)
    except OSError:
        pass


def _unlink_pointer_if_matches(dir_fd: int, pointer_name: str, expected_filename: str) -> None:
    try:
        pfd = os.open(pointer_name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dir_fd)
    except OSError:
        return
    try:
        pst = os.fstat(pfd)
        if not stat_mod.S_ISREG(pst.st_mode) or pst.st_size > 256:
            return
        content = os.read(pfd, 256).decode("utf-8", errors="ignore").strip()
    finally:
        os.close(pfd)
    if content == expected_filename:
        _safe_unlink_dir_entry(dir_fd, pointer_name)


def _read_validated_pointer(dir_fd: int, pointer_name: str, expected_uid: int) -> str | None:
    """Safely read an owner-only 0600 port pointer without following symlinks."""
    try:
        pfd = os.open(pointer_name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dir_fd)
    except OSError:
        return None
    try:
        pst = os.fstat(pfd)
        if (
            not stat_mod.S_ISREG(pst.st_mode)
            or pst.st_uid != expected_uid
            or (pst.st_mode & 0o777) != 0o600
            or pst.st_size > 256
        ):
            return None
        fname = os.read(pfd, 256).decode("utf-8", errors="strict").strip()
    except UnicodeDecodeError:
        return None
    finally:
        os.close(pfd)
    if not HANDOFF_BASENAME_RE.fullmatch(fname):
        return None
    return fname


def cleanup_local_bootstrap_artifacts(workdir_dir: Path, api_port: int | None = None) -> None:
    """Remove startup handoff HTML and pointer files for one port (or all if api_port is None)."""
    try:
        boot_dir = workdir_dir / LOCAL_BOOTSTRAP_DIR_NAME
        if not os.path.lexists(boot_dir):
            return
        dir_fd = _ensure_private_parent_and_open_bootstrap_dir(workdir_dir)
    except (OSError, RuntimeError):
        return
    uid = os.getuid()
    try:
        if api_port is not None:
            target_pointer = _pointer_filename(api_port)
            linked_handoff = _read_validated_pointer(dir_fd, target_pointer, uid)
            if linked_handoff is not None:
                _safe_unlink_dir_entry(dir_fd, linked_handoff)
            _safe_unlink_dir_entry(dir_fd, target_pointer)
            return

        with os.scandir(dir_fd) as it:
            names = [entry.name for entry in it]
        for name in names:
            if HANDOFF_BASENAME_RE.fullmatch(name) or (
                name.startswith("latest_handoff_") and name.endswith(".name")
            ):
                _safe_unlink_dir_entry(dir_fd, name)
    finally:
        os.close(dir_fd)


class LocalBootstrapManager:
    """Instance-bound single-use capability manager for loopback passwordless mode."""

    def __init__(self, *, workdir_dir: Path, api_host: str, api_port: int) -> None:
        self.workdir_dir = workdir_dir
        self.api_host = api_host
        self.api_port = int(api_port)
        self.instance_id = secrets.token_hex(16)
        self._hmac_key = secrets.token_bytes(32)
        self._lock = threading.Lock()
        self._bootstrap_entry: _CapabilityEntry | None = None
        self._reconnect_entry: _CapabilityEntry | None = None
        self._closed = False

    def _digest(self, purpose: str, raw_cap: str) -> bytes:
        msg = f"{self.instance_id}:{purpose}:{raw_cap}".encode("utf-8")
        return hmac.digest(self._hmac_key, msg, "sha256")

    def _remove_handoff_files_locked(self, handoff_filename: str | None) -> None:
        if not handoff_filename:
            return
        try:
            dir_fd = _ensure_private_parent_and_open_bootstrap_dir(self.workdir_dir)
        except (OSError, RuntimeError):
            return
        try:
            _unlink_pointer_if_matches(dir_fd, _pointer_filename(self.api_port), handoff_filename)
            _safe_unlink_dir_entry(dir_fd, handoff_filename)
        finally:
            os.close(dir_fd)

    def _cancel_and_cleanup_entry_locked(self, entry: _CapabilityEntry | None) -> None:
        if entry is None:
            return
        if entry.timer is not None:
            entry.timer.cancel()
            entry.timer = None
        self._remove_handoff_files_locked(entry.handoff_filename)
        entry.handoff_filename = None

    def _prune_expired_locked(self, now: float) -> None:
        if self._bootstrap_entry is not None and (
            self._bootstrap_entry.consumed or now >= self._bootstrap_entry.expires_at
        ):
            self._cancel_and_cleanup_entry_locked(self._bootstrap_entry)
            self._bootstrap_entry = None
        if self._reconnect_entry is not None and (
            self._reconnect_entry.consumed or now >= self._reconnect_entry.expires_at
        ):
            if self._reconnect_entry.timer is not None:
                self._reconnect_entry.timer.cancel()
                self._reconnect_entry.timer = None
            self._reconnect_entry = None

    def prune_expired(self) -> None:
        with self._lock:
            self._prune_expired_locked(time.monotonic())

    def issue_startup_handoff(self, *, ttl_seconds: float = 120.0) -> Path:
        """Create a single-use 0600 HTML auto-POST handoff capability file for this launch."""
        safe_ttl = max(5.0, min(float(ttl_seconds), 300.0))
        raw_cap = secrets.token_urlsafe(32)
        filename = f"launch-{self.instance_id[:12]}-{secrets.token_hex(6)}.html"
        origin = _format_loopback_origin(self.api_host, self.api_port)
        action_url = f"{origin}{HANDOFF_PATH}"
        csp = (
            f"default-src 'none'; "
            f"script-src 'sha256-{_INLINE_HANDOFF_SCRIPT_SHA256}'; "
            f"form-action {origin}; "
            f"base-uri 'none'"
        )
        document = (
            "<!doctype html>\n"
            "<html lang=\"en\">\n"
            "<head>\n"
            "  <meta charset=\"utf-8\">\n"
            "  <meta name=\"referrer\" content=\"no-referrer\">\n"
            f"  <meta http-equiv=\"Content-Security-Policy\" content=\"{html.escape(csp, quote=True)}\">\n"
            "  <title>Opening CTFForge Mission Control...</title>\n"
            "</head>\n"
            "<body>\n"
            f"  <form id=\"f\" method=\"POST\" action=\"{html.escape(action_url, quote=True)}\" autocomplete=\"off\">\n"
            f"    <input type=\"hidden\" name=\"capability\" value=\"{html.escape(raw_cap, quote=True)}\" autocomplete=\"off\">\n"
            "    <noscript><button type=\"submit\">Open CTFForge Mission Control</button></noscript>\n"
            "  </form>\n"
            f"  <script>{_INLINE_HANDOFF_SCRIPT}</script>\n"
            "</body>\n"
            "</html>\n"
        ).encode("utf-8")

        with self._lock:
            if self._closed:
                raise RuntimeError("LocalBootstrapManager is shut down")
            self._cancel_and_cleanup_entry_locked(self._bootstrap_entry)
            self._bootstrap_entry = None
            cleanup_local_bootstrap_artifacts(self.workdir_dir, self.api_port)

            dir_fd = _ensure_private_parent_and_open_bootstrap_dir(self.workdir_dir)
            pointer_name = _pointer_filename(self.api_port)
            tmp_ptr = f".tmp-ptr-{self.api_port}-{secrets.token_hex(6)}"
            try:
                html_fd = os.open(
                    filename,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                    0o600,
                    dir_fd=dir_fd,
                )
                try:
                    os.fchmod(html_fd, 0o600)
                    view = memoryview(document)
                    while view:
                        written = os.write(html_fd, view)
                        view = view[written:]
                finally:
                    os.close(html_fd)

                ptr_fd = os.open(
                    tmp_ptr,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                    0o600,
                    dir_fd=dir_fd,
                )
                try:
                    os.fchmod(ptr_fd, 0o600)
                    os.write(ptr_fd, f"{filename}\n".encode("ascii"))
                finally:
                    os.close(ptr_fd)
                os.replace(tmp_ptr, pointer_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
                pfd = os.open(pointer_name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dir_fd)
                try:
                    os.fchmod(pfd, 0o600)
                finally:
                    os.close(pfd)
            except Exception:
                _safe_unlink_dir_entry(dir_fd, tmp_ptr)
                _safe_unlink_dir_entry(dir_fd, filename)
                raise
            finally:
                os.close(dir_fd)

            timer = threading.Timer(safe_ttl + 1.0, self.prune_expired)
            timer.daemon = True
            timer.start()
            self._bootstrap_entry = _CapabilityEntry(
                digest=self._digest(PURPOSE_BOOTSTRAP, raw_cap),
                purpose=PURPOSE_BOOTSTRAP,
                expires_at=time.monotonic() + safe_ttl,
                consumed=False,
                handoff_filename=filename,
                timer=timer,
            )
            return self.workdir_dir / LOCAL_BOOTSTRAP_DIR_NAME / filename

    def issue_reconnect_capability(self, *, ttl_seconds: float = 300.0) -> str:
        """Mint at most one active single-use reconnect capability bound to this server instance."""
        safe_ttl = max(5.0, min(float(ttl_seconds), 600.0))
        raw_cap = secrets.token_urlsafe(32)
        with self._lock:
            if self._closed:
                raise RuntimeError("LocalBootstrapManager is shut down")
            self._prune_expired_locked(time.monotonic())
            if self._reconnect_entry is not None:
                if self._reconnect_entry.timer is not None:
                    self._reconnect_entry.timer.cancel()
                self._reconnect_entry = None
            self._reconnect_entry = _CapabilityEntry(
                digest=self._digest(PURPOSE_RECONNECT, raw_cap),
                purpose=PURPOSE_RECONNECT,
                expires_at=time.monotonic() + safe_ttl,
                consumed=False,
            )
        return raw_cap

    def consume(self, raw_cap: str, *, expected_purpose: str) -> bool:
        """Atomically consume a matching capability once; never unlinks active files on mismatch."""
        with self._lock:
            now = time.monotonic()
            self._prune_expired_locked(now)
            if self._closed or not isinstance(raw_cap, str) or not (32 <= len(raw_cap) <= 128):
                return False

            if expected_purpose == PURPOSE_BOOTSTRAP:
                entry = self._bootstrap_entry
            elif expected_purpose == PURPOSE_RECONNECT:
                entry = self._reconnect_entry
            else:
                return False

            if entry is None or entry.consumed or entry.purpose != expected_purpose or now >= entry.expires_at:
                return False

            candidate = self._digest(expected_purpose, raw_cap)
            if not hmac.compare_digest(entry.digest, candidate):
                return False

            entry.consumed = True
            if expected_purpose == PURPOSE_BOOTSTRAP:
                self._cancel_and_cleanup_entry_locked(entry)
                self._bootstrap_entry = None
            else:
                if entry.timer is not None:
                    entry.timer.cancel()
                    entry.timer = None
                self._reconnect_entry = None
            return True

    def shutdown(self) -> None:
        with self._lock:
            self._closed = True
            self._cancel_and_cleanup_entry_locked(self._bootstrap_entry)
            self._bootstrap_entry = None
            if self._reconnect_entry is not None:
                if self._reconnect_entry.timer is not None:
                    self._reconnect_entry.timer.cancel()
                self._reconnect_entry = None
            cleanup_local_bootstrap_artifacts(self.workdir_dir, self.api_port)


def _normalize_origin(raw: str) -> str:
    parsed = urlsplit(raw.strip())
    if not parsed.scheme or not parsed.netloc:
        return ""
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"


def resolve_or_bootstrap_local_operator(db: Session, username: str = "admin") -> User:
    """Resolve the sole active local admin or bootstrap one on an empty database.

    Never escalates a ``member`` account and fails closed if multiple active
    users exist or if existing users have no active administrator.
    """
    active_users = db.scalars(select(User).where(User.is_active.is_(True)).limit(2)).all()
    if len(active_users) == 1:
        if active_users[0].role != "admin":
            raise RuntimeError(
                "Passwordless local mode requires an active administrator account; "
                "refusing to escalate member"
            )
        return active_users[0]
    if len(active_users) > 1:
        raise RuntimeError(
            "Passwordless local mode only supports single-user local installations "
            "(multiple active users found)"
        )

    total_users = db.scalar(select(func.count()).select_from(User)) or 0
    if total_users > 0:
        raise RuntimeError(
            "Passwordless local mode cannot start: users exist but no active administrator is available"
        )

    db.rollback()
    reserve_writer(db)
    active_users = db.scalars(select(User).where(User.is_active.is_(True)).limit(2)).all()
    if len(active_users) == 1:
        if active_users[0].role != "admin":
            raise RuntimeError(
                "Passwordless local mode requires an active administrator account; "
                "refusing to escalate member"
            )
        return active_users[0]
    if len(active_users) > 1:
        raise RuntimeError(
            "Passwordless local mode only supports single-user local installations "
            "(multiple active users found)"
        )

    total_users = db.scalar(select(func.count()).select_from(User)) or 0
    if total_users > 0:
        raise RuntimeError(
            "Passwordless local mode cannot start: users exist but no active administrator is available"
        )

    clean_username = username.strip() or "admin"
    user = User(
        username=clean_username,
        email=None,
        password_hash=hash_password(secrets.token_urlsafe(48)),
        role="admin",
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


def sole_operator(db: Session) -> User:
    """Return the sole active administrator or raise 403."""
    users = db.scalars(select(User).where(User.is_active.is_(True)).limit(2)).all()
    if len(users) != 1 or users[0].role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Local mode requires a single active administrator",
        )
    return users[0]


def revoke_local_passwordless_sessions(db: Session) -> int:
    """Revoke all active sessions issued in passwordless local mode."""
    reserve_writer(db)
    now = utc_now()
    result = db.execute(
        update(SessionRecord)
        .where(
            SessionRecord.revoked_at.is_(None),
            or_(
                SessionRecord.token_hash.like("L%"),
                SessionRecord.user_agent.like(f"{LOCAL_SESSION_UA_PREFIX}%"),
            ),
        )
        .values(revoked_at=now)
    )
    db.commit()
    return int(result.rowcount or 0)


def is_loopback_host_header(raw_host: str, settings: Settings) -> bool:
    """Validate Host header strictly against loopback authority + expected port."""
    trimmed = raw_host.strip()
    if not trimmed or any(ch in trimmed for ch in (" ", "\t", "\r", "\n", "@", "/", "?", "#")):
        return False
    try:
        parsed = urlsplit(f"http://{trimmed}")
        port = parsed.port
    except ValueError:
        return False
    hostname = (parsed.hostname or "").lower()
    if settings.run_mode == RunMode.TEST and hostname == "testserver":
        return port is None or port == settings.api_port
    if hostname not in _LOOPBACK_HOSTS:
        return False
    if settings.run_mode == RunMode.TEST and port is None:
        return True
    return port == settings.api_port


def _has_common_loopback_network_headers(request: Request, settings: Settings) -> bool:
    for header_name in request.headers.keys():
        low_name = header_name.lower()
        if low_name == "forwarded" or low_name == "x-real-ip" or low_name.startswith("x-forwarded-"):
            return False

    client_host = request.client.host if request.client and request.client.host else ""
    allowed_ips = set(_LOOPBACK_CLIENT_IPS)
    if settings.run_mode == RunMode.TEST:
        allowed_ips.add("testclient")
    if client_host not in allowed_ips:
        return False

    hosts = request.headers.getlist("host")
    if len(hosts) != 1 or not is_loopback_host_header(hosts[0], settings):
        return False
    return True


def _is_top_level_cross_site_spa_navigation(request: Request) -> bool:
    """Allow only top-level GET/HEAD navigation to '/' (e.g. file:// 303 -> /)."""
    if request.method.upper() not in {"GET", "HEAD"}:
        return False
    if request.url.path != "/" or request.url.query:
        return False
    modes = [v.strip().lower() for v in request.headers.getlist("sec-fetch-mode")]
    dests = [v.strip().lower() for v in request.headers.getlist("sec-fetch-dest")]
    sites = [v.strip().lower() for v in request.headers.getlist("sec-fetch-site")]
    return modes == ["navigate"] and dests == ["document"] and sites == ["cross-site"]


def local_request_allowed(request: Request, settings: Settings) -> bool:
    """Fail-closed loopback client IP, Host, Origin, Sec-Fetch-Site, and proxy header check."""
    if not _has_common_loopback_network_headers(request, settings):
        return False

    if any(
        v.strip().lower() in ("cross-site", "same-site")
        for v in request.headers.getlist("sec-fetch-site")
    ) and not _is_top_level_cross_site_spa_navigation(request):
        return False

    allowed_origin_set = {_normalize_origin(origin) for origin in settings.allowed_origins if origin}
    for orig in request.headers.getlist("origin"):
        if _normalize_origin(orig) not in allowed_origin_set:
            return False

    return True


def local_handoff_request_allowed(request: Request, settings: Settings) -> bool:
    """Dedicated fail-closed check exclusively for ``POST /api/v1/auth/local-session/handoff``."""
    if not _has_common_loopback_network_headers(request, settings):
        return False

    allowed_origin_set = {_normalize_origin(origin) for origin in settings.allowed_origins if origin}

    origins = request.headers.getlist("origin")
    if len(origins) > 1:
        return False
    if len(origins) == 1:
        raw_orig = origins[0].strip()
        if raw_orig.lower() != "null" and _normalize_origin(raw_orig) not in allowed_origin_set:
            return False

    for referer in request.headers.getlist("referer"):
        if _normalize_origin(referer) not in allowed_origin_set:
            return False

    fetch_modes = request.headers.getlist("sec-fetch-mode")
    if len(fetch_modes) > 1 or (len(fetch_modes) == 1 and fetch_modes[0].strip().lower() != "navigate"):
        return False

    fetch_dests = request.headers.getlist("sec-fetch-dest")
    if len(fetch_dests) > 1 or (len(fetch_dests) == 1 and fetch_dests[0].strip().lower() != "document"):
        return False

    fetch_sites = request.headers.getlist("sec-fetch-site")
    if len(fetch_sites) > 1 or (
        len(fetch_sites) == 1 and fetch_sites[0].strip().lower() not in _HANDOFF_FETCH_SITES
    ):
        return False

    content_types = request.headers.getlist("content-type")
    if len(content_types) != 1:
        return False
    media_type = content_types[0].split(";", 1)[0].strip().lower()
    if media_type != "application/x-www-form-urlencoded":
        return False

    return True


def _issue_local_session_record(
    request: Request,
    db: Session,
    settings: Settings,
    *,
    flow: str,
) -> tuple[str, int, LoginResponse]:
    reserve_writer(db)
    user = sole_operator(db)
    now = utc_now()
    db.execute(
        delete(SessionRecord).where(
            SessionRecord.user_id == user.id,
            SessionRecord.token_hash.like("L%"),
            or_(SessionRecord.expires_at <= now, SessionRecord.revoked_at.is_not(None)),
        )
    )

    raw = generate_session_token()
    ttl = min(LOCAL_SESSION_MAX_TTL_SECONDS, settings.session_ttl_hours * 3600)
    client_ip = request.client.host if request.client and request.client.host else "127.0.0.1"
    raw_ua = (request.headers.get("user-agent") or "").strip()
    user_agent = f"{LOCAL_SESSION_UA_PREFIX}{raw_ua}"[:512]
    sess = SessionRecord(
        user_id=user.id,
        token_hash=session_lookup_hash(request, raw),
        csrf_salt=secrets.token_hex(16),
        ip_address=client_ip,
        user_agent=user_agent,
        expires_at=now + timedelta(seconds=ttl),
    )
    db.add(sess)
    db.flush()
    log_audit(
        db,
        action="auth.local_session.issued",
        actor_user_id=user.id,
        target_type="session",
        target_id=str(sess.id),
        metadata={"flow": flow},
        ip_address=client_ip,
    )
    csrf_token = derive_csrf_token(str(sess.id), sess.csrf_salt, settings.secret_key)
    result = LoginResponse(user=UserResponse.model_validate(user), csrf_token=csrf_token)
    db.commit()
    return raw, ttl, result


def _consume_capability_or_403(
    request: Request,
    raw_cap: str,
    *,
    expected_purpose: str,
) -> None:
    manager: LocalBootstrapManager | None = getattr(request.app.state, "local_bootstrap_manager", None)
    if manager is None or not manager.consume(raw_cap, expected_purpose=expected_purpose):
        logger = getattr(request.app.state, "logger", None)
        if logger is not None:
            logger.warning("Rejected local passwordless capability (%s)", expected_purpose)
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid or expired local capability",
            headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"},
        )


@router.post(HANDOFF_PATH)
async def bootstrap_handoff(request: Request, db: Session = Depends(get_db)) -> Response:
    """Validate single-use startup handoff form capability and redirect into Mission Control."""
    settings: Settings = request.app.state.settings
    if settings.auth_enabled:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not found")

    if not local_handoff_request_allowed(request, settings):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Local handoff access required",
            headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"},
        )

    raw_body = await request.body()
    if len(raw_body) > 512:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail="Request body too large",
            headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"},
        )
    try:
        decoded = raw_body.decode("utf-8")
        pairs = parse_qsl(decoded, keep_blank_values=True, strict_parsing=True)
    except (UnicodeDecodeError, ValueError):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid or expired local capability",
            headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"},
        ) from None

    if len(pairs) != 1 or pairs[0][0] != "capability" or not (32 <= len(pairs[0][1]) <= 128):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid or expired local capability",
            headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"},
        )

    _consume_capability_or_403(request, pairs[0][1], expected_purpose=PURPOSE_BOOTSTRAP)
    raw_cookie, ttl, _ = _issue_local_session_record(request, db, settings, flow="handoff")

    redirect = RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)
    redirect.headers["Cache-Control"] = "no-store"
    redirect.headers["Referrer-Policy"] = "no-referrer"
    redirect.set_cookie(
        key=settings.session_cookie_name,
        value=raw_cookie,
        httponly=True,
        samesite="strict",
        secure=False,
        max_age=ttl,
        path="/",
    )
    return redirect


@router.post(PATH, response_model=LoginResponse)
async def bootstrap(request: Request, response: Response, db: Session = Depends(get_db)) -> LoginResponse:
    """Validate single-use reconnect capability and mint a session cookie + CSRF token."""
    settings: Settings = request.app.state.settings
    if settings.auth_enabled:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not found")

    if not local_request_allowed(request, settings):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Local loopback access required",
            headers={"Cache-Control": "no-store"},
        )

    content_types = request.headers.getlist("content-type")
    media_type = content_types[0].split(";", 1)[0].strip().lower() if len(content_types) == 1 else ""
    if media_type != "application/json":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="JSON content type required",
            headers={"Cache-Control": "no-store"},
        )

    raw_body = await request.body()
    if len(raw_body) > 512:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail="Request body too large",
            headers={"Cache-Control": "no-store"},
        )
    try:
        parsed = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid or expired local capability",
            headers={"Cache-Control": "no-store"},
        ) from None

    if (
        not isinstance(parsed, dict)
        or set(parsed.keys()) != {"capability"}
        or type(parsed.get("capability")) is not str
        or not (32 <= len(parsed["capability"]) <= 128)
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid or expired local capability",
            headers={"Cache-Control": "no-store"},
        )

    _consume_capability_or_403(request, parsed["capability"], expected_purpose=PURPOSE_RECONNECT)
    raw_cookie, ttl, result = _issue_local_session_record(request, db, settings, flow="reconnect")

    response.set_cookie(
        key=settings.session_cookie_name,
        value=raw_cookie,
        httponly=True,
        samesite="strict",
        secure=False,
        max_age=ttl,
        path="/",
    )
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    return result
