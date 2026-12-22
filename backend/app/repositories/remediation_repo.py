"""外部 Agent 修复建议仓储：``incident_remediations`` 的创建、查询与计数。"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any
from uuid import uuid4

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.repositories.orm_models import IncidentRemediationORM

VALID_PRIORITIES: frozenset[str] = frozenset({"immediate", "high", "medium", "low"})


def _new_remediation_id() -> str:
    return f"rem_{uuid4().hex[:16]}"


def _normalize_step(item: Any, index: int) -> dict[str, Any]:
    if isinstance(item, str):
        text = item.strip()
        if not text:
            raise ValueError(f"steps[{index}] 不能为空")
        return {"title": text, "detail": "", "command": None, "risk_note": None}
    if isinstance(item, dict):
        title = str(item.get("title") or "").strip()
        detail = str(item.get("detail") or "").strip()
        command_raw = item.get("command")
        command = str(command_raw).strip() if command_raw not in (None, "") else None
        risk_raw = item.get("risk_note")
        risk_note = str(risk_raw).strip() if risk_raw not in (None, "") else None
        if not title and detail:
            title = detail[:80]
        if not title:
            raise ValueError(f"steps[{index}].title 不能为空")
        return {
            "title": title,
            "detail": detail,
            "command": command,
            "risk_note": risk_note,
        }
    raise ValueError(f"steps[{index}] 必须为字符串或对象")


class RemediationRepository:
    """``incident_remediations`` 的仓储实现。"""

    def __init__(self, session: Session) -> None:
        self._session = session

    def create(
        self,
        incident_id: str,
        *,
        summary: str,
        steps: Sequence[Any],
        source: str = "mcp_agent",
        agent_name: str = "external-agent",
        priority: str = "high",
        verification_steps: Sequence[str] | None = None,
        proposed_status: str | None = None,
    ) -> IncidentRemediationORM:
        clean_summary = (summary or "").strip()
        if not clean_summary:
            raise ValueError("summary 不能为空")

        normalized_priority = (priority or "high").strip().lower()
        if normalized_priority not in VALID_PRIORITIES:
            raise ValueError(
                f"非法优先级: {priority!r}（应为 {sorted(VALID_PRIORITIES)}）"
            )

        if not isinstance(steps, Sequence) or isinstance(steps, (str, bytes)) or len(steps) == 0:
            raise ValueError("steps 至少需要 1 条修复步骤")
        normalized_steps = [_normalize_step(item, i) for i, item in enumerate(steps)]

        normalized_verify = [
            str(item).strip() for item in (verification_steps or ()) if str(item).strip()
        ]
        clean_agent = (agent_name or "external-agent").strip()[:128] or "external-agent"
        clean_source = (source or "mcp_agent").strip()[:32] or "mcp_agent"

        orm = IncidentRemediationORM(
            remediation_id=_new_remediation_id(),
            incident_id=incident_id,
            source=clean_source,
            agent_name=clean_agent,
            priority=normalized_priority,
            summary=clean_summary,
            steps_json=normalized_steps,
            verification_steps_json=normalized_verify,
            proposed_status=(proposed_status or "").strip() or None,
        )
        self._session.add(orm)
        self._session.flush()
        return orm

    def list_by_incident(self, incident_id: str) -> list[IncidentRemediationORM]:
        stmt = (
            select(IncidentRemediationORM)
            .where(IncidentRemediationORM.incident_id == incident_id)
            .order_by(
                IncidentRemediationORM.created_at.desc(),
                IncidentRemediationORM.remediation_id.desc(),
            )
        )
        return list(self._session.scalars(stmt).all())

    def count_by_incident_ids(self, incident_ids: Sequence[str]) -> dict[str, int]:
        ids = [item for item in incident_ids if item]
        if not ids:
            return {}
        stmt = (
            select(
                IncidentRemediationORM.incident_id,
                func.count(IncidentRemediationORM.remediation_id),
            )
            .where(IncidentRemediationORM.incident_id.in_(ids))
            .group_by(IncidentRemediationORM.incident_id)
        )
        return {incident_id: int(count) for incident_id, count in self._session.execute(stmt).all()}


__all__ = ["RemediationRepository", "VALID_PRIORITIES"]
