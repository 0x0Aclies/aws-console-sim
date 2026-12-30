#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "=== 1. Backend pytest ==="
cd "$ROOT_DIR/backend"
./.venv/bin/python -m pytest -v

echo "=== 2. Frontend TypeScript & Vite Build ==="
cd "$ROOT_DIR/frontend"
npx tsc --noEmit
npm run build

echo "=== 3. Docker Compose Config Check ==="
cd "$ROOT_DIR"
docker compose config -q && echo "compose.yaml valid!"

echo "ALL STATIC & UNIT CHECKS PASSED"
