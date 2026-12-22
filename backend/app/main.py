"""LogSentinel 后端入口。

职责：
* 构造 FastAPI 实例；lifespan 启动时 ``init_db()`` 建表，并把 YAML 规则幂等同步入库
  （``preserve_user_overrides=True``，服务重启不抹掉前端在线启停 / 调参结果）；
* 开启 CORS，允许 Vite 开发服务器 ``http://localhost:5173`` 跨域直连；
* 注册全部业务路由到 ``/api/v1``（health / dashboard / ingest / replay / incidents /
  logs / rules / reports / stream）；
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
from app.api.dashboard import router as dashboard_router
from app.api.health import router as health_router
from app.api.incidents import router as incidents_router
from app.api.ingest import router as ingest_router
from app.api.logs import router as logs_router
from app.api.mcp import admin_router as mcp_admin_router
from app.api.mcp import transport_router as mcp_transport_router
from app.api.replay import router as replay_router
from app.api.reports import router as reports_router
from app.api.rules import router as rules_router
from app.api.stream import router as stream_router
from app.core.config import get_settings
from app.core.database import get_session_factory, init_db
from app.engine.rule_loader import load_rules_from_dir
from app.repositories.rule_repo import RuleRepository
from app.services.replay_service import resolve_backend_path

# backend/app/main.py -> backend/
BACKEND_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = BACKEND_DIR / "static"

CORS_ORIGINS: list[str] = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
]

API_PREFIX = "/api/v1"


def sync_rules_to_db() -> int:
    """把 YAML 规则幂等同步入库（保留库内用户覆写），返回同步条数。

    规则目录缺失 / YAML 非法时直接抛错：没有规则就没有检测能力，带着空规则表启动
    比启动失败更难排查。
    """
    settings = get_settings()
    rules_dir = resolve_backend_path(settings.rules_dir)
    definitions = load_rules_from_dir(rules_dir)

    session = get_session_factory()()
    try:
        synced = RuleRepository(session).upsert_from_definitions(
            definitions, preserve_user_overrides=True
        )
        session.commit()
        return synced
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    """应用启动时建表（幂等）并同步规则，离线一键启动无需任何迁移脚本。"""
    init_db()
    sync_rules_to_db()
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
        expose_headers=["Mcp-Session-Id"],
    )

    application.include_router(health_router, prefix=API_PREFIX)
    application.include_router(dashboard_router, prefix=API_PREFIX)
    application.include_router(ingest_router, prefix=API_PREFIX)
    application.include_router(replay_router, prefix=API_PREFIX)
    application.include_router(incidents_router, prefix=API_PREFIX)
    application.include_router(logs_router, prefix=API_PREFIX)
    application.include_router(rules_router, prefix=API_PREFIX)
    application.include_router(reports_router, prefix=API_PREFIX)
    application.include_router(stream_router, prefix=API_PREFIX)
    application.include_router(mcp_admin_router, prefix=API_PREFIX)
    application.include_router(mcp_transport_router)

    # 单端口演示模式：仅有构建产物时才挂载，避免遮蔽 API 路由并支持 React Router 刷新回退
    index_html = STATIC_DIR / "index.html"
    if index_html.is_file():
        assets_dir = STATIC_DIR / "assets"
        if assets_dir.is_dir():
            application.mount("/assets", StaticFiles(directory=assets_dir), name="static-assets")

        @application.get("/{full_path:path}", include_in_schema=False)
        def spa_fallback(full_path: str) -> FileResponse:
            if full_path.startswith("api/") or full_path == "mcp" or full_path.startswith("mcp/"):
                raise HTTPException(status_code=404, detail="Endpoint not found")
            candidate = (STATIC_DIR / full_path).resolve()
            if full_path and candidate.is_file() and STATIC_DIR.resolve() in candidate.parents:
                return FileResponse(candidate)
            return FileResponse(
                index_html,
                headers={"Cache-Control": "no-cache, no-store, must-revalidate"},
            )

    return application


app = create_app()


def run() -> None:
    """``logsentinel`` 控制台入口：启动 uvicorn。"""
    import uvicorn

    uvicorn.run("app.main:app", host="0.0.0.0", port=8000, reload=False)


if __name__ == "__main__":
    run()
