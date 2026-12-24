"""Session tokens, Synchronizer Token CSRF protection, and login rate limiting."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
from collections import defaultdict, deque


def generate_session_token() -> str:
    """Generate a cryptographically random 256-bit session token."""
    return secrets.token_urlsafe(32)


def hash_session_token(raw_token: str) -> str:
    """Return SHA-256 hex digest of a session token for database storage."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def derive_csrf_token(session_id: str, csrf_salt: str, secret_key: str) -> str:
    """Derive a session-bound Synchronizer CSRF token via HMAC-SHA256."""
    message = f"{session_id}:{csrf_salt}".encode("utf-8")
    return hmac.new(secret_key.encode("utf-8"), message, hashlib.sha256).hexdigest()


def verify_csrf_token(
    provided_token: str,
    session_id: str,
    csrf_salt: str,
    secret_key: str,
) -> bool:
    """Verify a provided CSRF token in constant time."""
    if not provided_token:
        return False
    expected = derive_csrf_token(session_id, csrf_salt, secret_key)
    return hmac.compare_digest(provided_token, expected)


class LoginRateLimiter:
    """Bounded in-memory sliding-window login rate limiter keyed by IP and username."""

    _MAX_BUCKETS = 2048

    def __init__(self, max_attempts: int = 5, window_seconds: int = 60) -> None:
        self._max_attempts = max_attempts
        self._ip_max_attempts = max(max_attempts * 3, 15)
        self._window_seconds = window_seconds
        self._events: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def _prune(self, key: str, now: float, *, delete_if_empty: bool = False) -> deque[float] | None:
        dq = self._events.get(key)
        if dq is None:
            return None if delete_if_empty else self._events[key]
        cutoff = now - self._window_seconds
        while dq and dq[0] < cutoff:
            dq.popleft()
        if delete_if_empty and not dq:
            self._events.pop(key, None)
            return None
        return dq

    def _sweep_if_needed(self, now: float) -> None:
        if len(self._events) <= self._MAX_BUCKETS:
            return
        cutoff = now - self._window_seconds
        empty_keys: list[str] = []
        for k, dq in self._events.items():
            while dq and dq[0] < cutoff:
                dq.popleft()
            if not dq:
                empty_keys.append(k)
        for k in empty_keys:
            self._events.pop(k, None)
        while len(self._events) > self._MAX_BUCKETS:
            oldest_key = min(self._events, key=lambda k: self._events[k][-1] if self._events[k] else 0.0)
            self._events.pop(oldest_key, None)

    def is_limited(self, client_ip: str, username: str) -> bool:
        """Return True if the user, IP+user pair, or shared IP exceeded its rate limit."""
        now = time.monotonic()
        user_low = username.strip().lower()
        checks = (
            (f"user:{user_low}", self._max_attempts),
            (f"pair:{client_ip}:{user_low}", self._max_attempts),
            (f"ip:{client_ip}", self._ip_max_attempts),
        )
        with self._lock:
            for key, threshold in checks:
                dq = self._prune(key, now, delete_if_empty=True)
                if dq is not None and len(dq) >= threshold:
                    return True
        return False

    def record_failure(self, client_ip: str, username: str) -> None:
        """Record a failed login attempt."""
        now = time.monotonic()
        user_low = username.strip().lower()
        with self._lock:
            for key in (
                f"user:{user_low}",
                f"pair:{client_ip}:{user_low}",
                f"ip:{client_ip}",
            ):
                dq = self._prune(key, now)
                assert dq is not None
                dq.append(now)
            self._sweep_if_needed(now)

    def reset_for_user(self, client_ip: str, username: str) -> None:
        """Clear failed attempts for the authenticated user without clearing shared IP counters."""
        user_low = username.strip().lower()
        with self._lock:
            self._events.pop(f"user:{user_low}", None)
            self._events.pop(f"pair:{client_ip}:{user_low}", None)
