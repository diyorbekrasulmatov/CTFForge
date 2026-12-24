# CTFForge System Architecture

> The active local design uses one FastAPI process, an inline job backend and SQLite WAL. See [ADR 0002](decisions/ADR-0002-local-writer-and-redaction-boundaries.md) for transaction ownership, publication order and output limits. The production topology, remote observations and cost estimates below are historical planning material. They were not verified during this recovery.

Shared request reauthorization lives in `backend/app/services/write_access.py`. The API adapter `backend/app/api/v1/write_access.py` binds file disclosures to current records. Session hooks defer registry publication until the root transaction commits, including nested SQLite savepoints.

Offline lab parsers and finding previews are described in [ADR 0003](decisions/ADR-0003-browser-local-inspection.md).

> **Architecture Style:** Security-Hardened Modular Monolith  
> **Primary Target:** Personal / small-team CTF investigation and automation platform

---

## 1. High-Level Component Topology

```text
Browser (React 19 SPA)
   │
   ▼  HTTPS / TLS (prod: 127.0.0.1:8443 via SSH tunnel; dev-local: 127.0.0.1:5174)
Caddy Reverse Proxy (prod / dev-docker)
   │
   ▼  HTTP/1.1 internal network (dev-local: 127.0.0.1:8080)
FastAPI Application (/api/v1)
   ├── Auth, CSRF & Audit Middleware
   ├── Domain Services (Challenges, Uploads, Analysis, Labs, AI Consent, Reports)
   ├── SSE Stream Hub (`JobEventBus`: in-process memory queues verified in `dev-local` / `test`; Redis Pub/Sub planned for multi-process)
   │
   ├──────────────────────────┬──────────────────────────┐
   ▼                          ▼                          ▼
Database                   Redis                   Artifact Storage
(PostgreSQL 16+ prod /     (RQ job queues &        (Content-addressed SHA256
 SQLite dev-local & test)   SSE event stream)       blobs outside web root)
                              │
               ┌──────────────┴──────────────┐
               ▼                             ▼
      worker-offline                 worker-net (optional)
  (No internet egress)           (Strict scope + IP pinning)
  - File Analyzer                - Nmap, FFuf, Nuclei
  - Crypto / Forensics / Binary  - Authorized HTTP replay
  - runner/executor.py           - runner/executor.py
```

---

## 2. Technology Stack & Version Pinning

### 2.1 Backend
- **Runtime:** Python 3.12+ (compatible with Oracle `3.12.3` and Kali `3.14.6`).
- **Web & Validation:** `fastapi`, `uvicorn[standard]`, `pydantic` v2, `pydantic-settings`, `python-multipart`.
- **Persistence & Migrations:** `sqlalchemy` 2.x, `alembic`, `psycopg[binary]` (prod PostgreSQL), `aiosqlite` / stdlib `sqlite3` (test/dev-local).
- **Queues & Streaming:** `redis`, `rq` (abstracted behind `JobBackend` supporting `InlineJobBackend` for `test`/`dev-local` and `RQJobBackend` for Redis mode).
- **Security:** `argon2-cffi` (Argon2id), `cryptography` (`Fernet` / `MultiFernet`), `httpx` (async outbound HTTP for optional consent-gated AI providers).
- **Tooling & Analysis Libs:** `python-magic`, `pillow`, `pycryptodome`, `numpy`, `scipy`, `zstandard`.

### 2.2 Frontend
- **Framework:** **React 19.3.x** + **React DOM 19.3.x**.
- **Build & Language:** Vite 8, **strict TypeScript** (`"strict": true`, `"noUncheckedIndexedAccess": true`), Tailwind CSS 4.
- **UI & Design System:** Custom React primitives, `lucide-react`, `framer-motion` (purposeful transitions respecting `prefers-reduced-motion`). Three selectable interfaces (**OBSIDIAN** default IDE workspace, **PARADOX** floating-window desktop OS, **GHOST PROTOCOL** structured monospace TUI) share a single live view host so switching never drops active state.
- **Typography & Colors:** Locally installed system fonts (zero external font/CDN requests) with semantic CSS custom properties per interface in `frontend/src/styles/index.css` and `frontend/src/styles/interfaces.css`.

---

## 3. Run Modes & Fail-Closed Production Guard

| Mode | Database | Job Execution | Auth / Secrets | Status & Intended Use |
|---|---|---|---|---|
| `test` | Ephemeral SQLite | Inline synchronous `JobBackend` | Ephemeral test secrets; mocked external HTTP | **Verified:** `pytest` automated suite |
| `dev-local` | SQLite (`data/ctfforge.db`) | Single-process `InlineJobBackend` | Local `.env`; loopback `127.0.0.1:8080` & `:5174` | **Verified:** Local single-worker development |
| `dev-docker` | PostgreSQL container | Redis + RQ worker container | Local dev secrets in `.env` | **Planned / Unverified:** Container scaffold only |
| `prod` | PostgreSQL | Redis + isolated `worker-offline` (+ optional `worker-net`) | Strictly validated secrets; Caddy `127.0.0.1:8443` | **Planned / Unverified:** Multi-process sync not yet implemented |

**Fail-Closed Startup Validation (`prod`):** FastAPI refuses to boot if any secret key (`SECRET_KEY`, `ENCRYPTION_KEYS`) is missing, malformed, or a placeholder; if `DEBUG=true`; if `ALLOW_HOST_EXECUTION=true`; or if `AUTH_ENABLED=false`.

### 3.1 Single-Process Deployment Boundary (Important)
Only single-process FastAPI (`--workers 1`) with `InlineJobBackend` (`dev-local` and `test`) is currently verified and supported. Multi-worker Uvicorn (`--workers > 1`) and external `RQJobBackend` workers (`worker/main.py`) remain **unsupported** until shared custom-regex registry synchronization, Redis-backed cross-process `JobEventBus` SSE streaming, live mid-flight Redis cancellation polling in `worker/main.py`, and PostgreSQL/Redis integration tests are completed. See `docs/SECURITY.md` §2.

---

## 4. Security Architecture Summary

### 4.1 Authentication & Coherent CSRF Protection
- **Passwords:** Argon2id (`argon2-cffi`) with explicit time/memory/parallelism parameters. No public registration; admins provision accounts with `admin` or `member` roles.
- **Sessions:** Cryptographically random 256-bit session token generated with `secrets.token_urlsafe(32)`, stored in DB only as its SHA-256 hash. Sent to the browser in an `HttpOnly`, `SameSite=Strict` cookie (`Secure` enabled in `prod` behind Caddy TLS).
- **CSRF Design (Synchronizer Token Pattern):**
  - Each active session derives a session-bound CSRF token (HMAC-SHA256 using server secret + session ID).
  - Returned via `GET /api/v1/auth/csrf` (and login response payload) for the SPA to store in memory and attach as `X-CSRF-Token` on all unsafe methods (`POST`, `PUT`, `PATCH`, `DELETE`).
  - Middleware also validates `Origin` / `Referer` against configured allowed origins and enforces `Content-Type: application/json` (except multipart uploads).
- **Rate Limiting & Audit:** Sliding-window login rate limiting per IP and username; immutable `audit_log` entries for auth events, user management, scope changes, secret updates, AI consent grants, and tool executions.

### 4.2 Subprocess Execution Boundary (`backend/runner/executor.py`)
- `backend/runner/executor.py` is the **sole module** in the entire backend allowed to import `subprocess` or spawn child processes (enforced via an AST static security test in `backend/tests/security/`).
- Every tool is declared in `backend/runner/registry/` with: `tool_id`, exact binary path, `worker_profile` (`offline` vs. `net`), typed Pydantic parameter schema, strict flag allowlist, resource limits (`RLIMIT_CPU`, `RLIMIT_AS`, `RLIMIT_FSIZE`, `RLIMIT_NPROC`), wall-clock timeout, process-group `SIGKILL` cleanup, and stdout/stderr byte caps.
- `shell=False` always; minimal sanitized `env`; per-job isolated temporary working directory cleaned up post-execution.

### 4.3 Upload & Archive Safety
- Enforce 50 MB per-file and 200 MB per-challenge limits in both Caddy and FastAPI streaming upload handlers.
- Ignore client MIME headers and untrusted filenames when writing to disk; store blobs content-addressed under `data/blobs/<sha256[:2]>/<sha256>` outside any static/web directory.
- Never execute uploaded binaries or extract archives in the API process. Archive inspection/extraction runs only in `worker-offline` with strict limits on entry count, per-entry size, total extracted bytes, nesting depth, compression ratio, and path safety (rejecting `..`, absolute paths, symlinks, hardlinks, and special files).

### 4.4 Network Scope & DNS Rebinding Protection (`worker-net`)
- Network jobs remain disabled unless explicitly enabled, configured with an active, confirmed, unexpired `Scope` record, and executed in `worker-net`.
- Targets are validated both at job submission and inside the worker right before execution, blocking loopback (`127.0.0.0/8`, `::1`), link-local (`169.254.0.0/16`, `fe80::/10`), cloud metadata (`169.254.169.254`), Docker bridge subnets, RFC1918 private ranges (unless explicitly permitted in the scope), and the host's own public IP.
- **DNS Rebinding Prevention:** Hostnames are resolved once during worker validation; every resolved IP must satisfy the scope policy. The validated IP is pinned directly for execution (via controlled egress proxy / IP-pinned connection with preserved `Host`/SNI headers) so tools cannot re-resolve DNS to a forbidden address. If IP pinning cannot be guaranteed for a specific tool, that tool stays disabled.

---

## 5. Offline Crypto & Forensics Lab Design

CTFForge implements its Crypto Lab (`backend/engines/crypto/`), Forensics & Steganography Lab (`backend/engines/forensics/`), Web Security Lab (browser-local static parsers), and Binary Analysis Lab (static ELF/PE header inspection) natively inside the application rather than embedding external web apps or iframes.

Key design guarantees:
1. All external CLI execution goes exclusively through `backend/runner/executor.py` (`shell=False`, typed allowlists, `bwrap` + `seccomp-BPF`).
2. Crypto Lab, Forensics Lab, Web Lab, and Binary Lab perform strictly offline analysis with bounded input sizes, cooperative budgets, and zero outbound network requests.
3. Optional recipe import supports CyberChef URL/JSON arrays and compatible JSON recipe bundles with strict schema validation and zero `eval`/`exec`.
4. Findings, notes, and encrypted flag candidates link directly into the challenge investigation graph and redacted Markdown report exporter.

---

## 6. Deployment & Container Targets

Docker Compose files (`compose.yaml`, `compose.prod.yaml`) and Dockerfiles (`docker/backend.Dockerfile`, `docker/worker.Dockerfile`, `docker/frontend.Dockerfile`) are prepared for `linux/amd64` and `linux/arm64` hosts running Caddy TLS on `127.0.0.1:8443`, PostgreSQL 16, and Redis 7. See [DEPLOYMENT.md](DEPLOYMENT.md) and [BACKUP_RESTORE.md](BACKUP_RESTORE.md).

> **Note:** Containerized PostgreSQL/Redis/Caddy deployment and multi-worker Uvicorn / `RQJobBackend` remain **unverified live** in this release. Only single-process FastAPI (`--workers 1`) + SQLite WAL + `InlineJobBackend` is currently verified.
