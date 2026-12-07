"""告警仓储：``alerts`` 与 ``alert_events`` 的写入、列举、归属回填与证据回溯。

``alert_events`` 是复合主键 ``(alert_id, event_id)``，同一告警重复引用同一事件会
触发主键冲突，因此 ``create_with_events`` 对事件 ID 去重后再插入。
"""

from __future__ import annotations

from typing import Sequence

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.repositories.orm_models import AlertEventORM, AlertORM, NormalizedEventORM


def _dedupe(values: Sequence[str]) -> list[str]:
    """保序去重并剔除空值。"""
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        if not value or value in seen:
            continue
        seen.add(value)
        result.append(value)
    return result


class AlertRepository:
    """``alerts`` / ``alert_events`` 的仓储实现。"""

    def __init__(self, session: Session) -> None:
        self._session = session

    def create(self, alert: AlertORM) -> AlertORM:
        """只插入告警本体（无证据事件关联时使用）。"""
        self._session.add(alert)
        self._session.flush()
        return alert

    def create_with_events(
        self, alert_orm: AlertORM, event_ids: Sequence[str]
    ) -> AlertORM:
        """插入告警并建立证据事件关联（事件 ID 保序去重）。"""
        self._session.add(alert_orm)
        self._session.flush()
        for event_id in _dedupe(event_ids):
            self._session.add(
                AlertEventORM(alert_id=alert_orm.alert_id, event_id=event_id)
            )
        self._session.flush()
        return alert_orm

    def list_by_batch(
        self,
        batch_id: str,
        *,
        severity: str | None = None,
        risk_domain: str | None = None,
        limit: int | None = None,
        offset: int = 0,
    ) -> list[AlertORM]:
        """按批次列告警，事件时间倒序（最新风险在前）。"""
        stmt = select(AlertORM).where(AlertORM.batch_id == batch_id)
        if severity:
            stmt = stmt.where(AlertORM.severity == severity)
        if risk_domain:
            stmt = stmt.where(AlertORM.risk_domain == risk_domain)
        stmt = stmt.order_by(AlertORM.first_seen.desc(), AlertORM.alert_id)
        if offset:
            stmt = stmt.offset(offset)
        if limit is not None:
            stmt = stmt.limit(limit)
        return list(self._session.scalars(stmt).all())

    def list_by_incident(self, incident_id: str) -> list[AlertORM]:
        """列某攻击链下的全部告警，按事件时间正序（还原攻击时间线）。"""
        stmt = (
            select(AlertORM)
            .where(AlertORM.incident_id == incident_id)
            .order_by(AlertORM.first_seen, AlertORM.alert_id)
        )
        return list(self._session.scalars(stmt).all())

    def link_to_incident(self, alert_ids: Sequence[str], incident_id: str) -> int:
        """把一批告警归属到指定攻击链，返回受影响行数。"""
        targets = _dedupe(alert_ids)
        if not targets:
            return 0
        stmt = (
            update(AlertORM)
            .where(AlertORM.alert_id.in_(targets))
            .values(incident_id=incident_id)
        )
        result = self._session.execute(stmt)
        self._session.flush()
        return int(result.rowcount or 0)

    def get_evidence_events(self, alert_id: str) -> list[NormalizedEventORM]:
        """回溯某告警的全部证据原始事件，按事件时间正序。"""
        stmt = (
            select(NormalizedEventORM)
            .join(AlertEventORM, AlertEventORM.event_id == NormalizedEventORM.event_id)
            .where(AlertEventORM.alert_id == alert_id)
            .order_by(NormalizedEventORM.timestamp, NormalizedEventORM.event_id)
        )
        return list(self._session.scalars(stmt).all())


__all__ = ["AlertRepository"]
