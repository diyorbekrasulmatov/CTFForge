#!/usr/bin/env bash
# Single-command CTFForge launcher (`./ctfforge` or `./scripts/start-dev.sh`).
# Prepares secrets (if missing), safely backs up SQLite before applying pending migrations,
# rebuilds the React SPA when frontend sources changed, and starts single-worker FastAPI.
set -euo pipefail
umask 077

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VENV_PY="${ROOT_DIR}/backend/.venv/bin/python"

MODE="prod-local"
PASSWORDLESS=true
PORT="8080"
DATA_DIR="${ROOT_DIR}/data"
FORCE_REBUILD="false"
CHECK_ONLY="false"
OPEN_BROWSER="true"

usage() {
  cat <<'EOF'
Usage: ./ctfforge [options]
  (no flags)          Start CTFForge in local loopback passwordless mode on http://127.0.0.1:8080
  --auth              Require username and password authentication
  --authenticated     Alias for --auth
  --no-browser        Do not automatically open the browser handoff page in passwordless mode
  --dev               Require password and also launch Vite hot-reload dev server on http://127.0.0.1:5174
  --port <PORT>       API port (default: 8080; ports 3000, 5173, 8000, 9001 are blocked)
  --data-dir <DIR>    Override data directory (default: ./data)
  --rebuild           Force rebuild of frontend/dist before starting
  --check             Run read-only preflight check and exit
  -h, --help          Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dev) MODE="dev-hmr"; PASSWORDLESS=false; shift ;;
    --auth|--authenticated) PASSWORDLESS=false; shift ;;
    --no-browser) OPEN_BROWSER="false"; shift ;;
    --port) PORT="${2:?missing port}"; shift 2 ;;
    --data-dir) DATA_DIR="${2:?missing directory}"; shift 2 ;;
    --rebuild) FORCE_REBUILD="true"; shift ;;
    --check) CHECK_ONLY="true"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

case "${PORT}" in
  ''|0*|*[!0-9]*) echo "Error: --port must be a numeric port without leading zeros." >&2; exit 2 ;;
  3000|5173|8000|9001) echo "Error: Port ${PORT} is reserved for existing services." >&2; exit 2 ;;
esac
if (( PORT < 1024 || PORT > 65535 )); then
  echo "Error: --port must be between 1024 and 65535." >&2
  exit 2
fi

if [[ ! -x "${VENV_PY}" ]]; then
  echo "Missing backend/.venv. Run 'make setup' first." >&2
  exit 1
fi

export PYTHONDONTWRITEBYTECODE=1
export PYTHONPATH="${ROOT_DIR}/backend"

if [[ "${CHECK_ONLY}" == "true" ]]; then
  exec "${VENV_PY}" -B "${ROOT_DIR}/scripts/preflight_check.py"
fi

if [[ ! -f "${ROOT_DIR}/.env" ]]; then
  "${ROOT_DIR}/scripts/gen-secrets.sh"
fi

mkdir -p -m 0700 "${DATA_DIR}/blobs" "${DATA_DIR}/work" "${DATA_DIR}/logs" "${DATA_DIR}/backups"
chmod 700 "${DATA_DIR}" "${DATA_DIR}/blobs" "${DATA_DIR}/work" "${DATA_DIR}/logs" "${DATA_DIR}/backups"

DB_FILE="${DATA_DIR}/ctfforge.db"
if [[ "${DATA_DIR}" != "${ROOT_DIR}/data" ]]; then
  export CTFFORGE_DATABASE_URL="sqlite:///${DB_FILE}"
  export CTFFORGE_STORAGE_DIR="${DATA_DIR}/blobs"
  export CTFFORGE_WORKDIR_DIR="${DATA_DIR}/work"
fi

cd "${ROOT_DIR}"

# If an existing SQLite DB has pending Alembic migrations, create a verified backup first.
if [[ -f "${DB_FILE}" ]]; then
  NEEDS_MIGRATION="$("${VENV_PY}" -B - "${ROOT_DIR}/backend/alembic.ini" "${ROOT_DIR}/backend/migrations" "${DB_FILE}" <<'PY'
import sqlite3, sys
from alembic.config import Config
from alembic.script import ScriptDirectory

ini_path, script_loc, db_path = sys.argv[1], sys.argv[2], sys.argv[3]
cfg = Config(ini_path)
cfg.set_main_option("script_location", script_loc)
head = ScriptDirectory.from_config(cfg).get_current_head()
conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
try:
    row = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='alembic_version'").fetchone()
    if not row:
        print("yes")
    else:
        ver = conn.execute("SELECT version_num FROM alembic_version").fetchone()
        print("no" if (ver and ver[0] == head) else "yes")
finally:
    conn.close()
PY
  )"
  if [[ "${NEEDS_MIGRATION}" == "yes" ]]; then
    echo "Pending database migration. Back up the database and authorize its upgrade before launch." >&2
    exit 1
  fi
fi

if [[ ! -f "${DB_FILE}" ]]; then
  echo "Initialize the database and create the local administrator before launching." >&2
  exit 1
fi

# Build (or rebuild) the React SPA if missing or stale compared to frontend sources.
DIST_INDEX="${ROOT_DIR}/frontend/dist/index.html"
NEED_BUILD="${FORCE_REBUILD}"
if [[ ! -f "${DIST_INDEX}" ]]; then
  NEED_BUILD="true"
elif [[ -n "$(find "${ROOT_DIR}/frontend/src" "${ROOT_DIR}/frontend/index.html" "${ROOT_DIR}/frontend/package.json" -newer "${DIST_INDEX}" -print -quit 2>/dev/null)" ]]; then
  NEED_BUILD="true"
fi

if [[ "${NEED_BUILD}" == "true" ]]; then
  echo "Building React Mission Control SPA (frontend/dist) ..."
  npm --prefix "${ROOT_DIR}/frontend" run build
fi

# Verify port availability cleanly before exec.
"${VENV_PY}" -B - "${PORT}" <<'PY'
import socket, sys
port = int(sys.argv[1])
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
    if s.connect_ex(("127.0.0.1", port)) == 0:
        print(f"Error: 127.0.0.1:{port} is already in use. Stop the existing process or pass --port <PORT>.", file=sys.stderr)
        raise SystemExit(1)
PY

export CTFFORGE_API_HOST=127.0.0.1
export CTFFORGE_API_PORT="${PORT}"

if [[ "${PASSWORDLESS}" == "true" ]]; then
  export CTFFORGE_AUTH_ENABLED=false
  export CTFFORGE_ALLOWED_ORIGINS="http://127.0.0.1:${PORT},http://localhost:${PORT}"
  WORKDIR_PATH="$("${VENV_PY}" -B - "${PORT}" <<'PY'
import sys
from app.config import get_settings
from app.local_operator import cleanup_local_bootstrap_artifacts

workdir = get_settings().workdir_dir
cleanup_local_bootstrap_artifacts(workdir, int(sys.argv[1]))
print(workdir)
PY
  )"

  echo "========================================================================"
  echo "CTFForge Local Passwordless Mode (loopback 127.0.0.1:${PORT} only)"
  echo "  - Single-user OS-account workstation boundary; single-use launcher handoff active."
  echo "  - Pass --auth to require username/password authentication (--no-browser to skip launch)."
  echo "========================================================================"

  "${VENV_PY}" -B -m uvicorn app.main:get_asgi_app --factory --host 127.0.0.1 --port "${PORT}" --workers 1 --no-proxy-headers &
  API_PID=$!
  cleanup_local() {
    kill "${API_PID}" 2>/dev/null || true
    wait "${API_PID}" 2>/dev/null || true
  }
  trap cleanup_local EXIT INT TERM

  HANDOFF_URI="$("${VENV_PY}" -B - "${PORT}" "${WORKDIR_PATH}" "${API_PID}" <<'PY'
import os, re, stat, sys, time
from pathlib import Path
from urllib.request import ProxyHandler, Request, build_opener

port = int(sys.argv[1])
workdir = Path(sys.argv[2])
api_pid = int(sys.argv[3])
pointer_name = f"latest_handoff_{port}.name"
name_re = re.compile(r"^launch-[0-9a-f]{12}-[0-9a-f]{12}\.html$")
opener = build_opener(ProxyHandler({}))
health_url = f"http://127.0.0.1:{port}/api/v1/health"

deadline = time.monotonic() + 20.0
ready = False
while time.monotonic() < deadline:
    try:
        os.kill(api_pid, 0)
    except OSError:
        raise SystemExit(1)
    try:
        with opener.open(Request(health_url, method="GET"), timeout=1.0) as resp:
            if resp.status == 200:
                ready = True
                break
    except Exception:
        pass
    time.sleep(0.1)

if not ready:
    print("Error: CTFForge backend failed to become ready in time.", file=sys.stderr)
    raise SystemExit(1)

uid = os.getuid()
flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_DIRECTORY", 0)
wfd = os.open(workdir, flags)
try:
    wst = os.fstat(wfd)
    if not stat.S_ISDIR(wst.st_mode) or wst.st_uid != uid:
        raise RuntimeError("Invalid workdir ownership")
    bfd = os.open("local_bootstrap", flags, dir_fd=wfd)
    try:
        bst = os.fstat(bfd)
        if not stat.S_ISDIR(bst.st_mode) or bst.st_uid != uid:
            raise RuntimeError("Invalid local_bootstrap directory ownership")
        pfd = os.open(pointer_name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=bfd)
        try:
            pst = os.fstat(pfd)
            if not stat.S_ISREG(pst.st_mode) or pst.st_uid != uid or (pst.st_mode & 0o777) != 0o600:
                raise RuntimeError("Invalid handoff pointer permissions")
            fname = os.read(pfd, 256).decode("utf-8", errors="strict").strip()
        finally:
            os.close(pfd)
        if not name_re.fullmatch(fname):
            raise RuntimeError("Invalid handoff filename")
        hfd = os.open(fname, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=bfd)
        try:
            hst = os.fstat(hfd)
            if not stat.S_ISREG(hst.st_mode) or hst.st_uid != uid or (hst.st_mode & 0o777) != 0o600:
                raise RuntimeError("Invalid handoff file permissions")
        finally:
            os.close(hfd)
    finally:
        os.close(bfd)
finally:
    os.close(wfd)

print((workdir / "local_bootstrap" / fname).resolve().as_uri())
PY
  )"
  echo "  - Single-use browser handoff: ${HANDOFF_URI}"
  if [[ "${OPEN_BROWSER}" == "true" && ( -n "${DISPLAY:-}" || -n "${WAYLAND_DISPLAY:-}" ) ]] && command -v xdg-open >/dev/null 2>&1; then
    xdg-open "${HANDOFF_URI}" >/dev/null 2>&1 &
  fi
  echo "Press Ctrl+C to stop."
  wait "${API_PID}"
  exit $?
fi

export CTFFORGE_AUTH_ENABLED=true
if [[ "${MODE}" == "dev-hmr" ]]; then
  export CTFFORGE_ALLOWED_ORIGINS="http://127.0.0.1:5174,http://localhost:5174,http://127.0.0.1:${PORT},http://localhost:${PORT}"
  echo "Starting CTFForge API on http://127.0.0.1:${PORT} and Vite HMR on http://127.0.0.1:5174 ..."
  "${VENV_PY}" -B -m uvicorn app.main:get_asgi_app --factory --host 127.0.0.1 --port "${PORT}" --workers 1 --no-proxy-headers &
  API_PID=$!
  cleanup() {
    kill "${API_PID}" 2>/dev/null || true
    wait "${API_PID}" 2>/dev/null || true
  }
  trap cleanup EXIT INT TERM
  npm --prefix "${ROOT_DIR}/frontend" run dev
else
  export CTFFORGE_ALLOWED_ORIGINS="http://127.0.0.1:${PORT},http://localhost:${PORT}"
  echo "Starting CTFForge on http://127.0.0.1:${PORT} (single-worker SQLite WAL + React SPA, auth enabled) ..."
  echo "Press Ctrl+C to stop."
  exec "${VENV_PY}" -B -m uvicorn app.main:get_asgi_app --factory --host 127.0.0.1 --port "${PORT}" --workers 1 --no-proxy-headers
fi
