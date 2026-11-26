#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BACKEND_REQS="${ROOT_DIR}/backend/requirements-dev.txt"
FRONTEND_DIR="${ROOT_DIR}/frontend"
VENV_DIR="${ROOT_DIR}/.venv"

if [[ ! -f "${ROOT_DIR}/.env.example" ]]; then
  echo "Missing required configuration template: ${ROOT_DIR}/.env.example" >&2
  exit 1
fi
if [[ ! -f "${BACKEND_REQS}" ]]; then
  echo "Missing development requirements: ${BACKEND_REQS}" >&2
  exit 1
fi
if ! python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)'; then
  echo "Python 3.10 or newer is required." >&2
  exit 1
fi

python3 -m venv "${VENV_DIR}"
echo "[1/2] Installing backend development dependencies"
"${VENV_DIR}/bin/python" -m pip install -r "${BACKEND_REQS}"

if [[ -f "${FRONTEND_DIR}/package-lock.json" ]]; then
  echo "[2/2] Installing frontend dependencies"
  (cd "${FRONTEND_DIR}" && npm ci)
fi

echo "Setup complete. Run locally with ./run.sh or build the stack with ./run.sh --docker."
