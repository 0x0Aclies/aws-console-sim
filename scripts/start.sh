#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${1:---local}"

if [[ "$MODE" == "--docker" ]]; then
  echo "Starting AWS Console Simulator via Docker Compose (strictly bound to 127.0.0.1)..."
  cd "$ROOT_DIR"
  docker compose up --build -d
  echo ""
  echo "Simulator started:"
  echo "  Console UI:       http://127.0.0.1:8080"
  echo "  Backend/AWS API:  http://127.0.0.1:8000"
  echo "  Stop:             ./scripts/stop.sh --docker"
  exit 0
fi

# Native local dev mode
VENV="$ROOT_DIR/backend/.venv"
LOG_DIR="$ROOT_DIR/.run"
mkdir -p "$LOG_DIR"

if [[ ! -x "$VENV/bin/python" ]]; then
  echo "Creating Python virtualenv..."
  python3 -m venv "$VENV" --system-site-packages
  "$VENV/bin/pip" install -r "$ROOT_DIR/backend/requirements.txt"
fi

MOTO_PORT="${MOTO_PORT:-5000}"
BACKEND_PORT="${BACKEND_PORT:-8000}"
FRONTEND_PORT="${FRONTEND_PORT:-5173}"

echo "Starting Moto Server on 127.0.0.1:${MOTO_PORT} (internal)..."
AWS_CONFIG_FILE=/dev/null AWS_SHARED_CREDENTIALS_FILE=/dev/null \
AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test AWS_DEFAULT_REGION=us-east-1 \
MOTO_IAM_LOAD_MANAGED_POLICIES=true \
nohup "$VENV/bin/moto_server" -H 127.0.0.1 -p "$MOTO_PORT" > "$LOG_DIR/moto.log" 2>&1 &
echo $! > "$LOG_DIR/moto.pid"

for i in $(seq 1 30); do
  if curl -sf "http://127.0.0.1:${MOTO_PORT}/moto-api/" >/dev/null 2>&1; then break; fi
  sleep 0.5
done

echo "Starting FastAPI Orchestrator & IAM Proxy on 127.0.0.1:${BACKEND_PORT}..."
cd "$ROOT_DIR/backend"
AWS_CONFIG_FILE=/dev/null AWS_SHARED_CREDENTIALS_FILE=/dev/null \
AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test AWS_DEFAULT_REGION=us-east-1 \
MOTO_URL="http://127.0.0.1:${MOTO_PORT}" MOTO_IAM_LOAD_MANAGED_POLICIES=true \
SIM_PUBLIC_ENDPOINT_URL="http://127.0.0.1:${BACKEND_PORT}" \
SIM_PORT="$BACKEND_PORT" \
nohup "$VENV/bin/python" -m uvicorn app.main:app --host 127.0.0.1 --port "$BACKEND_PORT" > "$LOG_DIR/backend.log" 2>&1 &
echo $! > "$LOG_DIR/backend.pid"

backend_ready=0
for i in $(seq 1 30); do
  if curl -sf "http://127.0.0.1:${BACKEND_PORT}/api/health" >/dev/null 2>&1; then backend_ready=1; break; fi
  sleep 0.5
done
if [[ "$backend_ready" -ne 1 ]]; then
  echo "ERROR: FastAPI backend failed to start. See $LOG_DIR/backend.log" >&2
  exit 1
fi

echo "Starting Vite Frontend on 127.0.0.1:${FRONTEND_PORT}..."
cd "$ROOT_DIR/frontend"
SIM_BACKEND_URL="http://127.0.0.1:${BACKEND_PORT}" \
nohup npm run dev -- --host 127.0.0.1 --port "$FRONTEND_PORT" > "$LOG_DIR/frontend.log" 2>&1 &
echo $! > "$LOG_DIR/frontend.pid"

for i in $(seq 1 30); do
  if curl -sf "http://127.0.0.1:${FRONTEND_PORT}" >/dev/null 2>&1; then break; fi
  sleep 0.5
done

echo ""
echo "AWS Console Simulator is ready:"
echo "  Console UI:       http://127.0.0.1:${FRONTEND_PORT}"
echo "  Backend/AWS API:  http://127.0.0.1:${BACKEND_PORT}"
echo "  Moto (internal):  http://127.0.0.1:${MOTO_PORT}"
echo "  Stop:             ./scripts/stop.sh"
