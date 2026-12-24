#!/usr/bin/env bash
# Fail-closed CTFForge restore script. Validates manifest completeness, checksums,
# archive safety, and SQLite integrity BEFORE modifying the target directory.
set -euo pipefail
umask 077

usage() {
  cat <<'EOF'
Usage: scripts/restore.sh --backup-dir <dir> --target-dir <dir> [--force-replace]
Verifies manifest coverage, SHA-256 checksums, tar safety, and SQLite integrity before restoring
into <target-dir> (0700/0600).
For PostgreSQL backups (database.pgdump), restores blobs and prints the exact pg_restore command.
EOF
}

BACKUP_DIR=""
TARGET_DIR=""
FORCE_REPLACE="false"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --backup-dir) BACKUP_DIR="${2:?missing value}"; shift 2 ;;
    --target-dir) TARGET_DIR="${2:?missing value}"; shift 2 ;;
    --force-replace) FORCE_REPLACE="true"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ -z "${BACKUP_DIR}" || -z "${TARGET_DIR}" ]]; then
  echo "Error: --backup-dir and --target-dir are required." >&2
  exit 2
fi

if [[ -L "${TARGET_DIR}" || -L "${TARGET_DIR}/blobs" ]]; then
  echo "Error: Refusing symlink target path under ${TARGET_DIR}" >&2
  exit 1
fi

if [[ ! -f "${BACKUP_DIR}/SHA256SUMS.txt" || ! -f "${BACKUP_DIR}/metadata.txt" ]]; then
  echo "Error: Required backup manifest files missing in ${BACKUP_DIR}" >&2
  exit 1
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PY_BIN="${ROOT_DIR}/backend/.venv/bin/python3"
if [[ ! -x "${PY_BIN}" ]]; then
  PY_BIN="$(command -v python3)"
fi

# Phase 1 (strictly read-only): Verify manifest coverage, tar safety, and SQLite integrity BEFORE touching TARGET_DIR.
"${PY_BIN}" -B - "${BACKUP_DIR}" <<'PY'
import re, sqlite3, sys, tarfile
from pathlib import Path

bdir = Path(sys.argv[1]).resolve()
meta_lines = (bdir / "metadata.txt").read_text(encoding="utf-8").splitlines()
meta = dict(line.split("=", 1) for line in meta_lines if "=" in line)
db_type = meta.get("db_type")
if db_type == "sqlite":
    expected_files = {"ctfforge.db", "blobs.tar", "metadata.txt"}
elif db_type == "postgresql":
    expected_files = {"database.pgdump", "blobs.tar", "metadata.txt"}
else:
    raise RuntimeError(f"Unsupported or missing db_type in metadata.txt: {db_type!r}")

listed = set()
line_re = re.compile(r"^[0-9a-f]{64}  ([A-Za-z0-9._-]+)$")
for raw in (bdir / "SHA256SUMS.txt").read_text(encoding="utf-8").splitlines():
    m = line_re.fullmatch(raw)
    if not m:
        raise RuntimeError(f"Invalid SHA256SUMS.txt line: {raw!r}")
    name = m.group(1)
    if name in listed:
        raise RuntimeError(f"Duplicate SHA256SUMS.txt entry: {name}")
    listed.add(name)

if listed != expected_files:
    raise RuntimeError(f"Incomplete or unexpected SHA256SUMS.txt coverage: got {sorted(listed)}, expected {sorted(expected_files)}")

for fname in expected_files:
    if not (bdir / fname).is_file() or (bdir / fname).is_symlink():
        raise RuntimeError(f"Missing or invalid backup artifact: {fname}")

# Pass 1 tar validation (purely read-only)
virtual_root = Path("/_ctfforge_virtual_blobs")
with tarfile.open(bdir / "blobs.tar", "r") as tf:
    for member in tf.getmembers():
        if member.issym() or member.islnk() or member.isdev() or not (member.isdir() or member.isfile()):
            raise RuntimeError(f"Refusing unsafe tar member: {member.name}")
        target = (virtual_root / member.name).resolve()
        if target != virtual_root and virtual_root not in target.parents:
            raise RuntimeError(f"Refusing path traversal member: {member.name}")

if db_type == "sqlite":
    src_uri = (bdir / "ctfforge.db").resolve().as_uri() + "?mode=ro"
    conn = sqlite3.connect(src_uri, uri=True)
    try:
        row = conn.execute("PRAGMA integrity_check").fetchone()
        if not row or row[0] != "ok":
            raise RuntimeError(f"Backup SQLite integrity check failed: {row}")
    finally:
        conn.close()
PY

# Verify cryptographic SHA-256 checksums BEFORE touching TARGET_DIR.
(
  cd "${BACKUP_DIR}"
  sha256sum --quiet -c SHA256SUMS.txt
)

if [[ -e "${TARGET_DIR}" ]]; then
  if [[ -n "$(ls -A "${TARGET_DIR}" 2>/dev/null || true)" && "${FORCE_REPLACE}" != "true" ]]; then
    echo "Error: Target directory ${TARGET_DIR} is not empty. Pass --force-replace to overwrite." >&2
    exit 1
  fi
fi

mkdir -p -m 0700 "${TARGET_DIR}" "${TARGET_DIR}/blobs"
chmod 0700 "${TARGET_DIR}" "${TARGET_DIR}/blobs"

# Pass 2 atomic tar extraction with strict 0700/0600 modes.
"${PY_BIN}" -B - "${BACKUP_DIR}/blobs.tar" "${TARGET_DIR}/blobs" <<'PY'
import os, sys, tarfile, tempfile
from pathlib import Path

tar_path, out_root = Path(sys.argv[1]), Path(sys.argv[2]).resolve()
with tarfile.open(tar_path, "r") as tf:
    members = tf.getmembers()
    for member in members:
        if member.issym() or member.islnk() or member.isdev() or not (member.isdir() or member.isfile()):
            raise RuntimeError(f"Refusing unsafe tar member: {member.name}")
        target = (out_root / member.name).resolve()
        if target != out_root and out_root not in target.parents:
            raise RuntimeError(f"Refusing path traversal member: {member.name}")
    for member in members:
        target = (out_root / member.name).resolve()
        if member.isdir():
            target.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.chmod(target, 0o700)
        elif member.isfile():
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.chmod(target.parent, 0o700)
            src = tf.extractfile(member)
            assert src is not None
            fd, tmp_name = tempfile.mkstemp(dir=target.parent, prefix=".restore-")
            try:
                os.chmod(tmp_name, 0o600)
                with os.fdopen(fd, "wb") as dst:
                    while True:
                        chunk = src.read(65536)
                        if not chunk:
                            break
                        dst.write(chunk)
                os.replace(tmp_name, target)
            except Exception:
                if os.path.exists(tmp_name):
                    os.unlink(tmp_name)
                raise
PY

if [[ -f "${BACKUP_DIR}/ctfforge.db" ]]; then
  TMP_DB="$(mktemp "${TARGET_DIR}/.ctfforge-db-restore-XXXXXXXX")"
  chmod 0600 "${TMP_DB}"
  cp "${BACKUP_DIR}/ctfforge.db" "${TMP_DB}"
  chmod 0600 "${TMP_DB}"
  mv -f "${TMP_DB}" "${TARGET_DIR}/ctfforge.db"
  rm -f "${TARGET_DIR}/ctfforge.db-wal" "${TARGET_DIR}/ctfforge.db-shm"
  "${PY_BIN}" -B - "${TARGET_DIR}/ctfforge.db" <<'PY'
import sqlite3, sys
conn = sqlite3.connect(sys.argv[1])
try:
    row = conn.execute("PRAGMA integrity_check").fetchone()
    if not row or row[0] != "ok":
        raise RuntimeError(f"Restored SQLite integrity check failed: {row}")
finally:
    conn.close()
PY
  echo "Restore complete and verified (SQLite + blobs) at ${TARGET_DIR}"
elif [[ -f "${BACKUP_DIR}/database.pgdump" ]]; then
  TMP_PG="$(mktemp "${TARGET_DIR}/.ctfforge-pg-restore-XXXXXXXX")"
  chmod 0600 "${TMP_PG}"
  cp "${BACKUP_DIR}/database.pgdump" "${TMP_PG}"
  chmod 0600 "${TMP_PG}"
  mv -f "${TMP_PG}" "${TARGET_DIR}/database.pgdump"
  echo "Blobs restored to ${TARGET_DIR}/blobs."
  echo "To restore PostgreSQL manually (using standard PG* env vars or libpq postgresql:// without +psycopg):"
  echo "  pg_restore --clean --if-exists --no-owner --no-privileges --dbname \"\${CTFFORGE_DATABASE_URL/postgresql+psycopg:/postgresql:}\" \"${TARGET_DIR}/database.pgdump\""
else
  echo "Error: Neither ctfforge.db nor database.pgdump found in backup." >&2
  exit 1
fi
