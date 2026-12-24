#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="${ROOT_DIR}/.env"
VENV_PY="${ROOT_DIR}/backend/.venv/bin/python"

if [[ -e "${ENV_FILE}" ]]; then
  echo "Refusing to overwrite existing .env at ${ENV_FILE}"
  exit 0
fi

if [[ ! -x "${VENV_PY}" ]]; then
  VENV_PY="$(command -v python3)"
fi

umask 077
"${VENV_PY}" - "${ROOT_DIR}" <<'PY'
import os
import secrets
import sys
from pathlib import Path
from cryptography.fernet import Fernet

root = Path(sys.argv[1])
env_path = root / ".env"

secret_key = secrets.token_urlsafe(48)
fernet_key = Fernet.generate_key().decode("ascii")

content = "\n".join([
    "CTFFORGE_RUN_MODE=dev-local",
    "CTFFORGE_DEBUG=false",
    "CTFFORGE_AUTH_ENABLED=true",
    "CTFFORGE_ALLOW_HOST_EXECUTION=false",
    f"CTFFORGE_SECRET_KEY={secret_key}",
    f"CTFFORGE_ENCRYPTION_KEYS={fernet_key}",
    f"CTFFORGE_DATABASE_URL=sqlite:///{root / 'data' / 'ctfforge.db'}",
    "CTFFORGE_REDIS_URL=redis://127.0.0.1:6379/0",
    "CTFFORGE_JOB_BACKEND=inline",
    f"CTFFORGE_STORAGE_DIR={root / 'data' / 'blobs'}",
    f"CTFFORGE_WORKDIR_DIR={root / 'data' / 'work'}",
    "CTFFORGE_MAX_FILE_SIZE_BYTES=52428800",
    "CTFFORGE_MAX_CHALLENGE_SIZE_BYTES=209715200",
    "CTFFORGE_API_HOST=127.0.0.1",
    "CTFFORGE_API_PORT=8080",
    "CTFFORGE_UI_PORT=5174",
    "CTFFORGE_ALLOWED_ORIGINS=http://127.0.0.1:5174,http://localhost:5174,http://127.0.0.1:8080,http://localhost:8080",
    "CTFFORGE_COOKIE_SECURE=false",
    "",
])

fd = os.open(env_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
try:
    os.write(fd, content.encode("utf-8"))
finally:
    os.close(fd)
PY

chmod 600 "${ENV_FILE}"
echo "Generated secure .env with 0600 permissions (secret values hidden)."
