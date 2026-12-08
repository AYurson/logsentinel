"""日志检索路由：``GET /api/v1/logs``。

分页与过滤条件下推到 :meth:`app.repositories.event_repo.EventRepository.search`
（一条 count + 一条分页查询，关键字 ``q`` 走 ORM 层的多列 LIKE）。
``severity_hint`` 在库内可空，出参统一兜底为 ``info``——前端契约里该字段必填。
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.repositories.event_repo import EventRepository
from app.repositories.orm_models import NormalizedEventORM
from app.schemas.api import NormalizedEventSchema, PaginatedResponse

router = APIRouter(tags=["logs"])


def _event_payload(row: NormalizedEventORM) -> dict[str, Any]:
    """ORM 行 → Schema 校验载荷（``metadata_json`` / 可空字段就地归一）。"""
    return {
        "event_id": row.event_id,
        "batch_id": row.batch_id,
        "timestamp": row.timestamp,
        "platform": row.platform,
        "source_type": row.source_type,
        "host": row.host,
        "actor_user": row.actor_user,
        "actor_process": row.actor_process,
        "actor_pid": row.actor_pid,
        "source_ip": row.source_ip,
        "action": row.action,
        "resource_type": row.resource_type,
        "resource_target": row.resource_target,
        "outcome": row.outcome or "unknown",
        "risk_domain": row.risk_domain or "neutral",
        "severity_hint": row.severity_hint or "info",
        "metadata": dict(row.metadata_json or {}),
        "raw_log": row.raw_log or "",
        "line_number": int(row.line_number or 0),
    }


@router.get("/logs", response_model=PaginatedResponse[NormalizedEventSchema])
def list_logs(
    batch_id: str | None = None,
    source_type: str | None = None,
    risk_domain: str | None = None,
    action: str | None = None,
    q: str | None = None,
    page: int = 1,
    page_size: int = 50,
    session: Session = Depends(get_db),
) -> PaginatedResponse[NormalizedEventSchema]:
    """多维检索归一化事件（可按批次 / 来源 / 风险域 / 行为 / 关键字过滤）。"""
    page = max(1, int(page or 1))
    page_size = max(1, int(page_size or 50))

    rows, total = EventRepository(session).search(
        batch_id=batch_id,
        source_type=source_type,
        risk_domain=risk_domain,
        action=action,
        q=q,
        page=page,
        page_size=page_size,
    )
    items = [NormalizedEventSchema.model_validate(_event_payload(row)) for row in rows]
    return PaginatedResponse[NormalizedEventSchema](
        items=items, total=total, page=page, page_size=page_size
    )


__all__ = ["router"]
