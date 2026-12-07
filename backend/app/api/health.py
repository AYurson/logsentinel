"""系统健康检查路由。"""

from __future__ import annotations

from fastapi import APIRouter

from app.core.config import get_settings

router = APIRouter(tags=["system"])


@router.get("/health")
def health() -> dict[str, str]:
    """返回服务存活状态、应用名与数据库形态（SQLite WAL）。"""
    settings = get_settings()
    return {
        "status": "ok",
        "app": settings.app_name,
        "database": "sqlite_wal",
    }


__all__ = ["router"]
