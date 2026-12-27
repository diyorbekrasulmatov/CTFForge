#!/usr/bin/env bash
# Builds the interface into a throwaway folder and runs the browser checks against it.
# Never touches frontend/dist, your data or docs/screenshots.
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: scripts/verify_browsers.sh [--screenshots DIR] [workflow] [smoke] [interfaces]
  workflow     upload -> analysis -> linked finding -> graph -> redacted report
  smoke        login, labs, assistant consent, knowledge base and passwordless mode
  interfaces   OBSIDIAN, PARADOX and GHOST switching with preserved drafts
With no names, all three run. Prerequisites: make browser-deps, chromium and chromedriver.
EOF
}

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PY="${CTFFORGE_PYTHON:-${ROOT_DIR}/backend/.venv/bin/python}"
SHOTS=""
CHECKS=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --screenshots) SHOTS="$(realpath -m -- "${2:?missing directory}")"; shift 2 ;;
    workflow|smoke|interfaces) CHECKS+=("$1"); shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done
((${#CHECKS[@]})) || CHECKS=(workflow smoke interfaces)

if ! command -v "${PY}" >/dev/null 2>&1 || [[ ! -x "${ROOT_DIR}/frontend/node_modules/.bin/vite" ]]; then
  echo "CTFForge is not installed yet. Run: make setup" >&2
  exit 1
fi
export PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="${ROOT_DIR}/backend"
"${PY}" -B "${ROOT_DIR}/scripts/browser_support.py"

BUILD_DIR="$(mktemp -d "${ROOT_DIR}/frontend/node_modules/.ctfforge-verify-XXXXXXXX")"
trap 'rm -rf -- "${BUILD_DIR}"' EXIT
(cd "${ROOT_DIR}/frontend" && node_modules/.bin/vite build --outDir "${BUILD_DIR}/dist" --logLevel warn)

if [[ -z "${SHOTS}" ]]; then
  SHOTS="$(mktemp -d "${TMPDIR:-/tmp}/ctfforge-screenshots-XXXXXXXX")"
fi

failed=()
for check in "${CHECKS[@]}"; do
  case "${check}" in
    workflow) cmd=(verify_workflow.py "${BUILD_DIR}/dist" --screenshots "${SHOTS}/workflow") ;;
    smoke) cmd=(verify_browser.py "${BUILD_DIR}/dist") ;;
    interfaces) cmd=(verify_multi_interface.py "${BUILD_DIR}/dist" --screenshots "${SHOTS}/interfaces") ;;
  esac
  echo "== ${check}"
  # SIGINT lets Python close the browser and test server before the hard limit.
  timeout --signal=INT --kill-after=20 300 "${PY}" -B "${ROOT_DIR}/scripts/${cmd[0]}" "${cmd[@]:1}" || failed+=("${check}")
done

echo "Screenshots: ${SHOTS}"
if ((${#failed[@]})); then
  echo "FAILED: ${failed[*]}" >&2
  exit 1
fi
echo "Browser checks passed: ${CHECKS[*]}"
