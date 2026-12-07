#!/usr/bin/env bash
# 开发模式：后端 uvicorn --reload (127.0.0.1:8000) + 前端 Vite dev server (5173)。
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BACKEND_DIR="$ROOT_DIR/backend"
FRONTEND_DIR="$ROOT_DIR/frontend"
PIDS=()

shutdown() {
  trap - INT TERM EXIT
  echo "[dev] 正在关闭子进程..."
  for pid in "${PIDS[@]}"; do
    kill "$pid" 2>/dev/null || true
  done
  wait 2>/dev/null || true
  exit 0
}
trap shutdown INT TERM EXIT

cd "$BACKEND_DIR"
./.venv/bin/uvicorn app.main:app --reload --host 127.0.0.1 --port 8000 &
PIDS+=("$!")

cd "$FRONTEND_DIR"
npm run dev &
PIDS+=("$!")

echo "[dev] backend  -> http://127.0.0.1:8000 (API 文档 /docs)"
echo "[dev] frontend -> http://localhost:5173"
wait -n
