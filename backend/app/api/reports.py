"""审计报告导出路由：``GET /api/v1/reports/export``。

渲染全部委托 :class:`app.services.report_service.ReportService`（Jinja2 双模板），
路由层只做格式白名单校验与错误码映射，并按前端期望返回 ``Content-Disposition``
附件头，使浏览器「另存为」直接得到 ``logsentinel-audit-<时间戳>.md|html``。
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.services.report_service import VALID_FORMATS, ReportService

router = APIRouter(tags=["reports"])


@router.get("/reports/export")
def export_report(
    format: str = "markdown",
    batch_id: str | None = None,
    incident_id: str | None = None,
    session: Session = Depends(get_db),
) -> Response:
    """导出全量 / 批次 / 单事件审计报告（``markdown`` 或 ``html``）。"""
    fmt = (format or "").strip().lower()
    if fmt not in VALID_FORMATS:
        raise HTTPException(
            status_code=400,
            detail=f"不支持的导出格式: {format!r}（应为 {list(VALID_FORMATS)}）",
        )

    try:
        content, media_type, filename = ReportService(session).export_report(
            fmt, batch_id=batch_id, incident_id=incident_id
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    return Response(
        content=content,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


__all__ = ["router"]
