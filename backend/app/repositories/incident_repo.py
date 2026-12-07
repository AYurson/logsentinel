"""攻击链仓储：``incidents`` 的创建、过滤列举、状态流转与研判结果落库。

``IncidentORM`` 不存 ``rule_id``（其归属由 ``alerts`` 侧的关联体现），因此
``create`` 接收关联引擎产出的 ``IncidentCandidate``（duck typing）或显式字段，
把阶段列表写入 ``stages_json``、摘要写入 ``summary``。
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Sequence

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.domain.models import IncidentStatus
from app.repositories.orm_models import IncidentORM

if TYPE_CHECKING:  # 仅用于类型标注，避免 repositories → engine 的运行期导入耦合
    from app.engine.correlator import IncidentCandidate

#: 合法处置状态集合。
VALID_STATUSES: frozenset[str] = frozenset(status.value for status in IncidentStatus)


class IncidentRepository:
    """``incidents`` 的仓储实现。"""

    def __init__(self, session: Session) -> None:
        self._session = session

    def create(
        self,
        incident: "IncidentCandidate | IncidentORM | Any",
        batch_id: str,
        *,
        status: str = "open",
    ) -> IncidentORM:
        """由关联引擎候选（或已构造的 ORM 行）创建攻击链记录。

        Args:
            incident: 具备 ``incident_id`` / ``title`` / ``risk_domain`` / ``severity`` /
                ``host`` / ``stages`` / ``summary`` / ``first_seen`` / ``last_seen`` 的对象。
            batch_id: 归属批次主键。
            status: 初始处置状态（默认 ``open``）。
        """
        if isinstance(incident, IncidentORM):
            orm = incident
            orm.batch_id = batch_id
        else:
            orm = IncidentORM(
                incident_id=getattr(incident, "incident_id", None) or _new_incident_id(),
                batch_id=batch_id,
                title=str(getattr(incident, "title", "") or "")[:512],
                risk_domain=str(getattr(incident, "risk_domain", "neutral") or "neutral"),
                severity=str(getattr(incident, "severity", "medium") or "medium"),
                status=status,
                host=getattr(incident, "host", None),
                stages_json=list(getattr(incident, "stages", []) or []),
                summary=str(getattr(incident, "summary", "") or ""),
                first_seen=incident.first_seen,
                last_seen=incident.last_seen,
            )
        self._session.add(orm)
        self._session.flush()
        return orm

    def get(self, incident_id: str) -> IncidentORM | None:
        """按主键取攻击链；不存在返回 ``None``。"""
        return self._session.get(IncidentORM, incident_id)

    def list_filtered(
        self,
        batch_id: str | None = None,
        risk_domain: str | None = None,
        severity: str | None = None,
        status: str | None = None,
        *,
        limit: int | None = None,
        offset: int = 0,
    ) -> list[IncidentORM]:
        """多维过滤攻击链，按 ``first_seen`` 倒序（最新事件在前）。"""
        stmt = select(IncidentORM)
        if batch_id:
            stmt = stmt.where(IncidentORM.batch_id == batch_id)
        if risk_domain:
            stmt = stmt.where(IncidentORM.risk_domain == risk_domain)
        if severity:
            stmt = stmt.where(IncidentORM.severity == severity)
        if status:
            stmt = stmt.where(IncidentORM.status == status)
        stmt = stmt.order_by(IncidentORM.first_seen.desc(), IncidentORM.incident_id)
        if offset:
            stmt = stmt.offset(offset)
        if limit is not None:
            stmt = stmt.limit(limit)
        return list(self._session.scalars(stmt).all())

    def update_status(self, incident_id: str, status: str) -> IncidentORM:
        """更新处置状态。

        Raises:
            KeyError: 攻击链不存在。
            ValueError: 状态不在 ``IncidentStatus`` 白名单内。
        """
        normalized = (status or "").strip().lower()
        if normalized not in VALID_STATUSES:
            raise ValueError(
                f"非法攻击链状态: {status!r}（应为 {sorted(VALID_STATUSES)}）"
            )
        incident = self._require(incident_id)
        incident.status = normalized
        self._session.flush()
        return incident

    def save_analysis(
        self, incident_id: str, source: str, markdown: str
    ) -> IncidentORM:
        """落库研判结果（``analysis_source`` 标识 LLM / 本地模板，``analysis_markdown`` 存正文）。"""
        incident = self._require(incident_id)
        incident.analysis_source = (source or "").strip() or None
        incident.analysis_markdown = markdown or ""
        self._session.flush()
        return incident

    # ------------------------------------------------------------------ 内部工具

    def _require(self, incident_id: str) -> IncidentORM:
        incident = self._session.get(IncidentORM, incident_id)
        if incident is None:
            raise KeyError(f"攻击链不存在: {incident_id!r}")
        return incident


def _new_incident_id() -> str:
    from uuid import uuid4

    return f"inc_{uuid4().hex}"


__all__ = ["IncidentRepository", "VALID_STATUSES"]
