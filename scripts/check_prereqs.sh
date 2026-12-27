#!/usr/bin/env bash
# Checks what `make setup` needs before it downloads anything. Changes nothing.
set -euo pipefail

problems=0
problem() { echo "Missing: $1" >&2; echo "    Fix: $2" >&2; problems=$((problems + 1)); }

if ! command -v python3 >/dev/null 2>&1; then
  problem "Python 3.12 or newer" "sudo apt install python3 python3-venv"
elif ! python3 -c 'import sys; raise SystemExit(sys.version_info < (3, 12))'; then
  problem "Python 3.12 or newer (found $(python3 -V 2>&1))" "install a newer Python and make sure 'python3' runs it"
elif ! python3 -c 'import ensurepip, venv' >/dev/null 2>&1; then
  problem "Python's venv module" "sudo apt install python3-venv"
fi

if ! command -v node >/dev/null 2>&1 || ! command -v npm >/dev/null 2>&1; then
  problem "Node.js 22.12 or newer with npm" "install it from https://nodejs.org or your package manager"
elif ! node -e 'const [a, b] = process.versions.node.split(".").map(Number); process.exit(a > 22 || (a === 22 && b >= 12) ? 0 : 1)'; then
  problem "Node.js 22.12 or newer (found $(node --version))" "install a newer version from https://nodejs.org"
fi

if ((problems)); then
  echo "Setup stopped before changing anything. Fix the items above and run 'make setup' again." >&2
  exit 1
fi

if ! command -v bwrap >/dev/null 2>&1; then
  echo "Note: bubblewrap is not installed. CTFForge will start, but its analysis tools stay blocked." >&2
  echo "      Fix: sudo apt install bubblewrap" >&2
fi
