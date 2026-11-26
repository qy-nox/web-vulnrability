#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BACKEND_DIR="${ROOT_DIR}/backend"
COMPOSE_FILE="${ROOT_DIR}/docker-compose.yml"
HEALTH_CHECK_MAX_ATTEMPTS="${HEALTH_CHECK_MAX_ATTEMPTS:-40}"

if [[ "${1:-}" == "--help" ]]; then
  echo "Usage: ./run.sh [--docker]"
  echo "  (default)  Install backend deps and run FastAPI locally on :8000"
  echo "  --docker   Build and run the complete Docker Compose stack"
  exit 0
fi

if [[ "${1:-}" == "--docker" ]]; then
  if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
    echo "Docker and a running Docker daemon are required." >&2
    exit 1
  fi
  if [[ ! -f "${ROOT_DIR}/.env.example" ]]; then
    echo "Missing required configuration template: ${ROOT_DIR}/.env.example" >&2
    exit 1
  fi
  if [[ ! -f "${ROOT_DIR}/.env" ]]; then
    cp "${ROOT_DIR}/.env.example" "${ROOT_DIR}/.env"
    echo "Created .env from .env.example. Set POSTGRES_PASSWORD before retrying." >&2
    exit 1
  fi
  if grep -q '^POSTGRES_PASSWORD=$' "${ROOT_DIR}/.env"; then
    echo "Set a strong POSTGRES_PASSWORD in .env before starting the stack." >&2
    exit 1
  fi
  if [[ -z "${FRONTEND_PORT:-}" ]]; then
    FRONTEND_PORT="$(sed -n 's/^FRONTEND_PORT=//p' "${ROOT_DIR}/.env" | head -n 1)"
  fi
  if [[ -z "${BACKEND_PORT:-}" ]]; then
    BACKEND_PORT="$(sed -n 's/^BACKEND_PORT=//p' "${ROOT_DIR}/.env" | head -n 1)"
  fi
  FRONTEND_PORT="${FRONTEND_PORT:-3000}"
  BACKEND_PORT="${BACKEND_PORT:-8000}"

  docker compose -f "${COMPOSE_FILE}" up --build -d
  for service in postgres backend frontend; do
    container_id="$(docker compose -f "${COMPOSE_FILE}" ps -q "${service}")"
    state="unknown"
    for ((attempt = 0; attempt < HEALTH_CHECK_MAX_ATTEMPTS; attempt++)); do
      if [[ -n "${container_id}" ]]; then
        state="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}no-healthcheck{{end}}' "${container_id}")"
      else
        state="not-created"
      fi
      if [[ "${state}" == "healthy" ]]; then
        break
      fi
      sleep 2
    done
    if [[ "${state}" != "healthy" ]]; then
      echo "Service '${service}' did not become healthy (last state: ${state})." >&2
      exit 1
    fi
  done

  curl -fsS --max-time 10 "http://127.0.0.1:${FRONTEND_PORT}/" >/dev/null
  curl -fsS --max-time 10 "http://127.0.0.1:${BACKEND_PORT}/api/health" >/dev/null
  echo "Frontend: http://localhost:${FRONTEND_PORT}"
  echo "Backend:  http://localhost:${BACKEND_PORT}"
  echo "API docs: http://localhost:${BACKEND_PORT}/docs"
  exit 0
fi

if ! python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)'; then
  echo "Python 3.10 or newer is required." >&2
  exit 1
fi

cd "${BACKEND_DIR}"
PYTHON="${ROOT_DIR}/.venv/bin/python"
if [[ ! -x "${PYTHON}" ]]; then
  PYTHON="python3"
fi
"${PYTHON}" -m pip install -r requirements.txt
PYTHONPATH=. "${PYTHON}" -m uvicorn src.api.app:app --host 127.0.0.1 --port "${BACKEND_PORT:-8000}" --reload
