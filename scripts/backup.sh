#!/usr/bin/env bash
# Safe, atomic CTFForge backup script (SQLite WAL online backup or PostgreSQL pg_dump + blobs).
# Never copies or prints .env secrets; preserve CTFFORGE_ENCRYPTION_KEYS separately!
set -euo pipefail
umask 077

usage() {
  cat <<'EOF'
Usage: scripts/backup.sh --output-dir <dir> [--db-path <sqlite.db>] [--blobs-dir <dir>] [--pg]
For PostgreSQL backups, pass --pg and set CTFFORGE_PG_BACKUP_URL (or standard PGHOST/PGUSER/PGDATABASE/PGPASSFILE)
in the environment so database passwords never appear in process command lines.
Creates a private (0700) timestamped backup directory with SHA256SUMS.txt.
EOF
}

OUT_DIR=""
DB_PATH=""
BLOBS_DIR=""
USE_PG="false"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --output-dir) OUT_DIR="${2:?missing value}"; shift 2 ;;
    --db-path) DB_PATH="${2:?missing value}"; shift 2 ;;
    --blobs-dir) BLOBS_DIR="${2:?missing value}"; shift 2 ;;
    --pg) USE_PG="true"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ -z "${OUT_DIR}" ]]; then
  echo "Error: --output-dir is required." >&2
  exit 2
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PY_BIN="${ROOT_DIR}/backend/.venv/bin/python3"
if [[ ! -x "${PY_BIN}" ]]; then
  PY_BIN="$(command -v python3)"
fi

if [[ "${USE_PG}" != "true" && -z "${DB_PATH}" ]]; then
  DB_PATH="${ROOT_DIR}/data/ctfforge.db"
fi
if [[ -z "${BLOBS_DIR}" ]]; then
  BLOBS_DIR="${ROOT_DIR}/data/blobs"
fi

mkdir -p -m 0700 "${OUT_DIR}"
SNAP_DIR="$(mktemp -d "${OUT_DIR%/}/ctfforge-backup-$(date -u +%Y%m%dT%H%M%SZ)-XXXXXXXX")"
chmod 0700 "${SNAP_DIR}"
SUCCESS="false"
cleanup() {
  if [[ "${SUCCESS}" != "true" && -n "${SNAP_DIR}" && -d "${SNAP_DIR}" ]]; then
    rm -rf "${SNAP_DIR}"
  fi
}
trap cleanup EXIT

if [[ "${USE_PG}" == "true" ]]; then
  command -v pg_dump >/dev/null 2>&1 || { echo "Error: pg_dump not found in PATH" >&2; exit 1; }
  if [[ -n "${CTFFORGE_PG_BACKUP_URL:-}" ]]; then
    # Normalize SQLAlchemy postgresql+psycopg:// URLs into standard libpq PG* environment variables
    # so credentials are never placed on pg_dump's command line.
    PG_ENV="$("${PY_BIN}" -B - <<'PY'
import os, shlex
from urllib.parse import unquote, urlsplit

raw = os.environ["CTFFORGE_PG_BACKUP_URL"]
norm = raw.replace("postgresql+psycopg://", "postgresql://", 1)
u = urlsplit(norm)
if u.scheme not in ("postgresql", "postgres"):
    raise SystemExit("CTFFORGE_PG_BACKUP_URL must use postgresql:// or postgresql+psycopg://")
if u.hostname:
    print(f"export PGHOST={shlex.quote(u.hostname)}")
if u.port:
    print(f"export PGPORT={shlex.quote(str(u.port))}")
if u.username:
    print(f"export PGUSER={shlex.quote(unquote(u.username))}")
if u.password is not None:
    print(f"export PGPASSWORD={shlex.quote(unquote(u.password))}")
if u.path and u.path != "/":
    print(f"export PGDATABASE={shlex.quote(unquote(u.path.lstrip('/')))}")
PY
    )"
    eval "${PG_ENV}"
  fi
  pg_dump --format=custom --no-owner --no-privileges --file="${SNAP_DIR}/database.pgdump"
  chmod 0600 "${SNAP_DIR}/database.pgdump"
  DB_TYPE="postgresql"
else
  if [[ ! -f "${DB_PATH}" ]]; then
    echo "Error: SQLite database not found at ${DB_PATH}" >&2
    exit 1
  fi
  "${PY_BIN}" -B - "${DB_PATH}" "${SNAP_DIR}/ctfforge.db" <<'PY'
import sqlite3, sys
from pathlib import Path

src_uri = Path(sys.argv[1]).resolve().as_uri() + "?mode=ro"
dst_path = sys.argv[2]
src = sqlite3.connect(src_uri, uri=True)
dst = sqlite3.connect(dst_path)
try:
    src.backup(dst)
    row = dst.execute("PRAGMA integrity_check").fetchone()
    if not row or row[0] != "ok":
        raise RuntimeError(f"Backup SQLite integrity check failed: {row}")
finally:
    dst.close()
    src.close()
PY
  chmod 0600 "${SNAP_DIR}/ctfforge.db"
  DB_TYPE="sqlite"
fi

if [[ -d "${BLOBS_DIR}" ]]; then
  tar --numeric-owner -C "${BLOBS_DIR}" -cf "${SNAP_DIR}/blobs.tar" .
  chmod 0600 "${SNAP_DIR}/blobs.tar"
else
  mkdir -p -m 0700 "${SNAP_DIR}/_empty_blobs"
  tar --numeric-owner -C "${SNAP_DIR}/_empty_blobs" -cf "${SNAP_DIR}/blobs.tar" .
  rmdir "${SNAP_DIR}/_empty_blobs"
  chmod 0600 "${SNAP_DIR}/blobs.tar"
fi

cat > "${SNAP_DIR}/metadata.txt" <<EOF
format=ctfforge-backup-v1
created_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)
db_type=${DB_TYPE}
note=Vault keys (CTFFORGE_ENCRYPTION_KEYS) are NOT stored in this backup; store them separately.
EOF
chmod 0600 "${SNAP_DIR}/metadata.txt"

(
  cd "${SNAP_DIR}"
  if [[ "${DB_TYPE}" == "postgresql" ]]; then
    sha256sum database.pgdump blobs.tar metadata.txt > SHA256SUMS.txt
  else
    sha256sum ctfforge.db blobs.tar metadata.txt > SHA256SUMS.txt
  fi
  chmod 0600 SHA256SUMS.txt
  sha256sum --quiet -c SHA256SUMS.txt
)

SUCCESS="true"
echo "Backup created and verified: ${SNAP_DIR}"
echo "Reminder: Keep CTFFORGE_ENCRYPTION_KEYS backed up separately to decrypt vault records."
