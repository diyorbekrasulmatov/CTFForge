# ADR-0001: Foundation, Authentication, CSRF, and Local Execution Architecture

- **Status:** Accepted
- **Date:** 2026-11-19
- **Phase:** Phase 1

## Context
CTFForge requires a secure, modular monolithic foundation that works offline in `test` and `dev-local` modes while mirroring the security boundaries required for future `prod` deployment behind a TLS reverse proxy (Caddy on `127.0.0.1:8443`).

## Decisions
1. **Authentication & Sessions:**
   - Passwords hashed with Argon2id (`argon2-cffi`). Public registration disabled; admin provisions accounts (`admin` / `member`).
   - Sessions use 256-bit random tokens (`secrets.token_urlsafe(32)`), persisted in `sessions` strictly as SHA-256 hashes, delivered in `HttpOnly`, `SameSite=Strict` cookies.
2. **Coherent CSRF Protection (Synchronizer Token Pattern):**
   - Every session derives a session-bound HMAC-SHA256 CSRF token from `(session_id, csrf_salt, secret_key)`.
   - The SPA retrieves the token via `/api/v1/auth/login` or `GET /api/v1/auth/csrf`, holds it in memory, and sends `X-CSRF-Token` on all unsafe HTTP methods (`POST`, `PUT`, `PATCH`, `DELETE`), alongside strict `Origin` / `Referer` validation.
3. **Encryption at Rest (`MultiFernet`):**
   - Secret settings, flags (Phase 2+), and AI keys (Phase 8+) use `cryptography.fernet.MultiFernet` with key rotation support.
4. **Run Modes & Fail-Closed Guard:**
   - Support `test`, `dev-local`, `dev-docker`, and `prod`.
   - `prod` refuses startup when secrets are placeholders/missing, `DEBUG=true`, `ALLOW_HOST_EXECUTION=true`, or `AUTH_ENABLED=false`.
5. **Local Dependency Policy:**
   - Backend uses `backend/.venv` (`--system-site-packages`) leveraging Kali's installed Python 3.14 stack (`fastapi 0.135.3`, `SQLAlchemy 2.0.48`, `alembic 1.18.4`, `argon2-cffi 25.1.0`, `cryptography 47.0.0`, `pytest 9.0.3`, etc.).
   - Frontend pins React 19.3.1 + Vite 8.3.8 + Tailwind CSS 4.3.5 + Framer Motion 12.43.0 + Lucide React 0.546.0 installed offline from local npm cache.

## Consequences
- Zero global package mutations or network installs needed for Phase 1–5 MVP development.
- Security guarantees (fail-closed prod guard, CSRF rejection, Argon2id, MultiFernet, structured secret-scrubbed logs) are verifiable automatically in `pytest`.
