# CTFForge Development Guide

## Local Prerequisites
- Python 3.12+ (`3.14.6` verified on Kali)
- Node.js 22+ & npm (`24.18.0` / `11.16.0` verified on Kali)
- Offline CLI tools: `file`, `strings`, `exiftool`, `binwalk3` (or `binwalk`)
- For browser checks only: Chromium, ChromeDriver and `make browser-deps` (see [TESTING.md](TESTING.md#browser-checks))

## Project-Local Environment Setup
Never install Python or Node packages globally or pass `--break-system-packages`.

1. Set up the local virtualenv, frontend dependencies, secrets, and database:
   ```bash
   make setup
   ```
   *(Or manually create `backend/.venv`, install `backend/requirements-dev.txt`, and run `npm --prefix frontend ci`.)*
2. Generate local `.env` (`0600`, never printed or overwritten):
   ```bash
   ./scripts/gen-secrets.sh
   ```
3. Run Alembic migrations:
   ```bash
   PYTHONPATH=backend backend/.venv/bin/python -m alembic -c backend/alembic.ini upgrade head
   ```
4. Bootstrap an admin user:
   ```bash
   PYTHONPATH=backend backend/.venv/bin/python -m app.cli create-admin --username admin
   ```
5. Start backend + built UI (`127.0.0.1:8080`):
   ```bash
   ./scripts/start-dev.sh
   ```
   Optional frontend HMR (`127.0.0.1:5174` -> `:8080`):
   ```bash
   npm --prefix frontend run dev
   ```

## Supported Runtime Boundary (`dev-local`)
- Local development runs cleanly as a **single FastAPI process** (`uvicorn --workers 1` with SQLite WAL + `InlineJobBackend`).
- Multi-worker Uvicorn (`--workers > 1`) and `JOB_BACKEND=rq` (`worker/main.py`) are **not yet supported or verified** because custom regex registry/quotas (`backend/app/core/logging.py`) and live SSE (`JobEventBus`) are currently process-local, `worker/main.py` checks cancel flags only prior to job launch, and live PostgreSQL/Redis runtimes are untested. See `docs/SECURITY.md` §2 for prerequisites.
