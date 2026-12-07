"""LogSentinel 后端入口。

职责：
* 构造 FastAPI 实例（lifespan 启动时自动 ``init_db()`` 建表）；
* 开启 CORS，允许 Vite 开发服务器 ``http://localhost:5173`` 跨域直连；
* 注册 ``/api/v1`` 路由（当前为健康检查，后续阶段追加 ingest / incidents / stream 等）；
* 若 ``backend/static/index.html`` 存在（``scripts/demo.sh`` 构建产物），
  自动挂载为单端口演示前端。
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app import __version__
from app.api.health import router as health_router
from app.core.config import get_settings
from app.core.database import init_db

# backend/app/main.py -> backend/
BACKEND_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = BACKEND_DIR / "static"

CORS_ORIGINS: list[str] = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
]

API_PREFIX = "/api/v1"


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    """应用启动时建表（幂等），离线一键启动无需任何迁移脚本。"""
    init_db()
    yield


def create_app() -> FastAPI:
    """按当前配置构建 FastAPI 应用。"""
    settings = get_settings()

    application = FastAPI(
        title=settings.app_name,
        description="Linux 主机日志行为级安全入侵与隐私侵犯分析服务",
        version=__version__,
        lifespan=lifespan,
    )
    application.add_middleware(
        CORSMiddleware,
        allow_origins=CORS_ORIGINS,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    application.include_router(health_router, prefix=API_PREFIX)

    # 单端口演示模式：仅有构建产物时才挂载，避免遮蔽 API 路由并支持 React Router 刷新回退
    index_html = STATIC_DIR / "index.html"
    if index_html.is_file():
        assets_dir = STATIC_DIR / "assets"
        if assets_dir.is_dir():
            application.mount("/assets", StaticFiles(directory=assets_dir), name="static-assets")

        @application.get("/{full_path:path}", include_in_schema=False)
        def spa_fallback(full_path: str) -> FileResponse:
            if full_path.startswith("api/"):
                raise HTTPException(status_code=404, detail="API endpoint not found")
            candidate = (STATIC_DIR / full_path).resolve()
            if full_path and candidate.is_file() and STATIC_DIR.resolve() in candidate.parents:
                return FileResponse(candidate)
            return FileResponse(index_html)

    return application


app = create_app()


def run() -> None:
    """``logsentinel`` 控制台入口：启动 uvicorn。"""
    import uvicorn

    uvicorn.run("app.main:app", host="0.0.0.0", port=8000, reload=False)


if __name__ == "__main__":
    run()
