#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${1:---local}"

if [[ "$MODE" == "--docker" ]]; then
  cd "$ROOT_DIR"
  docker compose down
  exit 0
fi

LOG_DIR="$ROOT_DIR/.run"
for svc in frontend backend moto; do
  if [[ -f "$LOG_DIR/$svc.pid" ]]; then
    pid="$(cat "$LOG_DIR/$svc.pid")"
    if kill -0 "$pid" 2>/dev/null; then
      pkill -P "$pid" 2>/dev/null || true
      kill "$pid" 2>/dev/null || true
      echo "Stopped $svc (pid $pid)"
    fi
    rm -f "$LOG_DIR/$svc.pid"
  fi
done
