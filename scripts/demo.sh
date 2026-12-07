#!/usr/bin/env bash
# 单端口离线演示：构建前端产物 -> 拷贝到 backend/static -> uvicorn 监听 0.0.0.0:8000。
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BACKEND_DIR="$ROOT_DIR/backend"
FRONTEND_DIR="$ROOT_DIR/frontend"
STATIC_DIR="$BACKEND_DIR/static"

echo "[demo] 构建前端 (npm run build)..."
cd "$FRONTEND_DIR"
npm run build

echo "[demo] 发布产物到 backend/static/..."
rm -rf "${STATIC_DIR:?}/"*
mkdir -p "$STATIC_DIR"
cp -r "$FRONTEND_DIR"/dist/* "$STATIC_DIR/"

echo "[demo] 单端口离线演示启动: http://0.0.0.0:8000"
cd "$BACKEND_DIR"
exec ./.venv/bin/uvicorn app.main:app --host 0.0.0.0 --port 8000
