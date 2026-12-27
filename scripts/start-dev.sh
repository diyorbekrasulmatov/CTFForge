#!/usr/bin/env bash
# Single-command CTFForge launcher (`./ctfforge` or `./scripts/start-dev.sh`).
# Prepares secrets (if missing), refuses to start on a missing or outdated database and says how to fix it,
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
CHECK_ARGS=()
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
  --check             Run read-only preflight check and exit (0 ready, 1 fix first, 2 starts but tools blocked)
  --json              With --check, print the full machine-readable report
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
    --json) CHECK_ARGS+=(--json); shift ;;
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
  echo "CTFForge is not installed yet (backend/.venv is missing). Run: make setup" >&2
  exit 1
fi

export PYTHONDONTWRITEBYTECODE=1
export PYTHONPATH="${ROOT_DIR}/backend"

if [[ "${CHECK_ONLY}" == "true" ]]; then
  exec "${VENV_PY}" -B "${ROOT_DIR}/scripts/preflight_check.py" "${CHECK_ARGS[@]}"
fi

if [[ ! -f "${ROOT_DIR}/.env" ]]; then
  "${ROOT_DIR}/scripts/gen-secrets.sh"
fi

mkdir -p -m 0700 "${DATA_DIR}/blobs" "${DATA_DIR}/work" "${DATA_DIR}/logs" "${DATA_DIR}/backups"
chmod 700 "${DATA_DIR}" "${DATA_DIR}/blobs" "${DATA_DIR}/work" "${DATA_DIR}/logs" "${DATA_DIR}/backups"
# Resolve before changing directory so a relative --data-dir keeps pointing at the same folder.
DATA_DIR="$(cd "${DATA_DIR}" && pwd)"

DB_FILE="${DATA_DIR}/ctfforge.db"
MAKE_SUFFIX=""
if [[ "${DATA_DIR}" != "${ROOT_DIR}/data" ]]; then
  export CTFFORGE_DATABASE_URL="sqlite:///${DB_FILE}"
  export CTFFORGE_STORAGE_DIR="${DATA_DIR}/blobs"
  export CTFFORGE_WORKDIR_DIR="${DATA_DIR}/work"
  MAKE_SUFFIX=" DATA_DIR=$(printf '%q' "${DATA_DIR}")"
fi

cd "${ROOT_DIR}"

if [[ ! -f "${DB_FILE}" ]]; then
  cat >&2 <<EOF
No CTFForge database at ${DB_FILE}.
First-time setup, from ${ROOT_DIR}:
  make db-init${MAKE_SUFFIX}   # create the database
  make admin${MAKE_SUFFIX}     # create your sign-in account
Then start CTFForge again.
EOF
  exit 1
fi

# Never migrate implicitly: report the schema state and the exact backup and upgrade commands.
DB_STATE="$("${VENV_PY}" -B - "${ROOT_DIR}/backend/alembic.ini" "${ROOT_DIR}/backend/migrations" "${DB_FILE}" <<'PY'
import sqlite3, sys
from pathlib import Path
from alembic.config import Config
from alembic.script import ScriptDirectory

ini_path, script_loc, db_path = sys.argv[1], sys.argv[2], sys.argv[3]
cfg = Config(ini_path)
cfg.set_main_option("script_location", script_loc)
scripts = ScriptDirectory.from_config(cfg)
known = {rev.revision for rev in scripts.walk_revisions()}
conn = sqlite3.connect(Path(db_path).as_uri() + "?mode=ro", uri=True)
try:
    row = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='alembic_version'").fetchone()
    if not row:
        print("outdated")
    else:
        ver = conn.execute("SELECT version_num FROM alembic_version").fetchone()
        if ver and ver[0] == scripts.get_current_head():
            print("current")
        else:
            print("newer" if ver and ver[0] not in known else "outdated")
finally:
    conn.close()
PY
)"
if [[ "${DB_STATE}" == "newer" ]]; then
  echo "The database at ${DB_FILE} was created by a newer CTFForge version. Nothing was changed." >&2
  echo "Use that newer version, or restore a backup made by this one (docs/BACKUP_RESTORE.md)." >&2
  exit 1
fi
if [[ "${DB_STATE}" != "current" ]]; then
  cat >&2 <<EOF
The database at ${DB_FILE} needs an upgrade for this version. Nothing was changed.
Stop any running CTFForge, then from ${ROOT_DIR}:
  ./scripts/backup.sh --output-dir $(printf '%q' "${DATA_DIR}/backups") --db-path $(printf '%q' "${DB_FILE}") --blobs-dir $(printf '%q' "${DATA_DIR}/blobs")
  make db-init${MAKE_SUFFIX}   # applies the upgrade
Then start CTFForge again.
EOF
  exit 1
fi

if [[ "${PASSWORDLESS}" != "true" ]]; then
  HAS_ACCOUNT="$("${VENV_PY}" -B - "${DB_FILE}" <<'PY'
import sqlite3, sys
from pathlib import Path

conn = sqlite3.connect(Path(sys.argv[1]).as_uri() + "?mode=ro", uri=True)
try:
    print("yes" if conn.execute("SELECT 1 FROM users WHERE is_active = 1 LIMIT 1").fetchone() else "no")
finally:
    conn.close()
PY
  )"
  if [[ "${HAS_ACCOUNT}" != "yes" ]]; then
    echo "There is no active account to sign in with. From ${ROOT_DIR}, run: make admin${MAKE_SUFFIX}" >&2
    exit 1
  fi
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
  if ! command -v npm >/dev/null 2>&1 || [[ ! -d "${ROOT_DIR}/frontend/node_modules" ]]; then
    echo "The web interface needs to be built, but Node.js/npm or its packages are missing. Run: make setup" >&2
    exit 1
  fi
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
