# CTFForge Deployment Guide (Docker Compose & Reverse Proxy)

> **Runtime Status:** Only single-process FastAPI (`--workers 1`) + SQLite WAL + `InlineJobBackend` is **verified live** in this release. Docker Compose (`compose.yaml` + `compose.prod.yaml`) with PostgreSQL 16, Redis 7, and Caddy `:8443` is **statically prepared** and has not been live-tested in a container daemon during this release.

---

## 1. Runtime Modes Matrix

| Runtime Mode | Status | Notes |
|---|---|---|
| Single-process FastAPI (`--workers 1`) + SQLite WAL + `InlineJobBackend` | **Verified** | Default local workflow via `./ctfforge --auth` or `./ctfforge`. |
| Docker Compose (`compose.yaml` + `compose.prod.yaml`) | **Statically prepared / Unverified live** | Multi-arch (`linux/amd64`, `linux/arm64`), non-root `USER ctfforge`, `cap_drop: ALL`, `read_only: true`. |
| Multi-worker FastAPI (`--workers > 1`) & `RQJobBackend` | **Experimental / Unsupported** | Custom flag regex registry and SSE `JobEventBus` remain process-local. Keep `--workers 1` and `CTFFORGE_JOB_BACKEND=inline`. |

---

## 2. Container Security Considerations

- **Bubblewrap inside Docker:** Default Docker seccomp/AppArmor profiles often block unprivileged user namespaces needed by `bwrap`. When blocked, tools configured for confinement fail closed and show as unavailable in the UI.
- **Reverse Proxy Header Trust:** `compose.prod.yaml` defaults `FORWARDED_ALLOW_IPS` to `127.0.0.1` instead of `*`. If you deploy behind Caddy or another reverse proxy, set `CTFFORGE_FORWARDED_ALLOW_IPS` to that proxy's exact IP or trusted internal subnet CIDR.
- **Loopback Binding:** Keep Caddy bound to `127.0.0.1:8443` and access remote servers through an SSH local port forward (`ssh -N -L 8443:127.0.0.1:8443 <host>`) instead of exposing the port publicly.

---

## 3. Preparing Production Configuration

1. Run the read-only preflight check:
   ```bash
   ./ctfforge --check
   ```
2. Create a private `.env.prod` (`chmod 600`, never commit) containing:
   - `CTFFORGE_RUN_MODE=prod`
   - `CTFFORGE_DEBUG=false`
   - `CTFFORGE_AUTH_ENABLED=true`
   - `CTFFORGE_ALLOW_HOST_EXECUTION=false`
   - `CTFFORGE_COOKIE_SECURE=true`
   - `CTFFORGE_JOB_BACKEND=inline`
   - `CTFFORGE_ALLOWED_ORIGINS=https://127.0.0.1:8443,https://localhost:8443`
   - Strong random URL-safe `CTFFORGE_DB_PASSWORD`
   - `CTFFORGE_SECRET_KEY` (`>= 48` random characters)
   - `CTFFORGE_ENCRYPTION_KEYS` (generated Fernet key)
3. Validate and launch Compose:
   ```bash
   docker compose --env-file .env.prod -f compose.yaml -f compose.prod.yaml config
   docker compose --env-file .env.prod -f compose.yaml -f compose.prod.yaml up -d --build
   docker compose --env-file .env.prod -f compose.yaml -f compose.prod.yaml exec api alembic -c alembic.ini upgrade head
   docker compose --env-file .env.prod -f compose.yaml -f compose.prod.yaml exec api python3 -m app.cli create-admin --username admin
   curl -sk https://127.0.0.1:8443/api/v1/health
   ```

See [BACKUP_RESTORE.md](BACKUP_RESTORE.md) for backup, restore, and key rotation procedures.
