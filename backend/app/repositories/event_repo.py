"""事件仓储：``normalized_events`` 的批量写入、按批次列举与多维检索。

写入侧接收领域模型 ``NormalizedEvent``，负责把枚举字段解包为字符串、``metadata``
落到 ``metadata_json``；读取侧返回 ORM 行，并提供 ``to_domain_event`` 反向转换，
让上层（服务/API）可以只在领域模型上工作。
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Sequence

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.domain.models import NormalizedEvent
from app.repositories.orm_models import NormalizedEventORM


def _enum_value(value: Any) -> Any:
    return value.value if isinstance(value, Enum) else value


def to_event_orm(event: NormalizedEvent) -> NormalizedEventORM:
    """领域事件 → ORM 行（枚举解包、``metadata`` → ``metadata_json``）。"""
    return NormalizedEventORM(
        event_id=event.event_id,
        batch_id=event.batch_id,
        timestamp=event.timestamp,
        platform=_enum_value(event.platform),
        source_type=_enum_value(event.source_type),
        host=event.host,
        actor_user=event.actor_user,
        actor_process=event.actor_process,
        actor_pid=event.actor_pid,
        source_ip=event.source_ip,
        action=_enum_value(event.action),
        resource_type=_enum_value(event.resource_type),
        resource_target=event.resource_target,
        outcome=_enum_value(event.outcome),
        risk_domain=_enum_value(event.risk_domain),
        severity_hint=_enum_value(event.severity_hint),
        metadata_json=dict(event.metadata or {}),
        raw_log=event.raw_log or "",
        line_number=event.line_number or 0,
    )


def to_domain_event(orm: NormalizedEventORM) -> NormalizedEvent:
    """ORM 行 → 领域事件（供检索结果直接复用规则引擎 / 前端序列化）。"""
    return NormalizedEvent(
        event_id=orm.event_id,
        batch_id=orm.batch_id,
        timestamp=orm.timestamp,
        platform=orm.platform,
        source_type=orm.source_type,
        host=orm.host,
        actor_user=orm.actor_user,
        actor_process=orm.actor_process,
        actor_pid=orm.actor_pid,
        source_ip=orm.source_ip,
        action=orm.action,
        resource_type=orm.resource_type,
        resource_target=orm.resource_target,
        outcome=orm.outcome,
        risk_domain=orm.risk_domain,
        severity_hint=orm.severity_hint,
        metadata=dict(orm.metadata_json or {}),
        raw_log=orm.raw_log or "",
        line_number=orm.line_number or 0,
    )


class EventRepository:
    """``normalized_events`` 的仓储实现。"""

    def __init__(self, session: Session) -> None:
        self._session = session

    def bulk_create(self, events: Sequence[NormalizedEvent]) -> list[NormalizedEventORM]:
        """批量写入归一化事件并 flush（一次 add_all + 一次 flush，避免逐条往返）。"""
        if not events:
            return []
        rows = [to_event_orm(event) for event in events]
        self._session.add_all(rows)
        self._session.flush()
        return rows

    def list_by_batch(
        self,
        batch_id: str,
        *,
        limit: int | None = None,
        offset: int = 0,
        since: datetime | None = None,
        until: datetime | None = None,
    ) -> list[NormalizedEventORM]:
        """按批次列事件，按事件时间升序；可选时间区间 ``[since, until)``。"""
        stmt = select(NormalizedEventORM).where(NormalizedEventORM.batch_id == batch_id)
        if since is not None:
            stmt = stmt.where(NormalizedEventORM.timestamp >= since)
        if until is not None:
            stmt = stmt.where(NormalizedEventORM.timestamp < until)
        stmt = stmt.order_by(
            NormalizedEventORM.timestamp, NormalizedEventORM.event_id
        )
        if offset:
            stmt = stmt.offset(offset)
        if limit is not None:
            stmt = stmt.limit(limit)
        return list(self._session.scalars(stmt).all())

    def search(
        self,
        batch_id: str | None = None,
        source_type: str | None = None,
        risk_domain: str | None = None,
        action: str | None = None,
        q: str | None = None,
        page: int = 1,
        page_size: int = 20,
    ) -> tuple[list[NormalizedEventORM], int]:
        """多维检索事件，返回 ``(当前页结果, 命中总数)``。

        ``q`` 为关键字模糊匹配（原始日志、目标资源、用户、进程、主机、来源 IP 任一命中）。
        分页参数非法时收敛到 ``page>=1``、``page_size>=1``。
        """
        page = max(1, int(page or 1))
        page_size = max(1, int(page_size or 20))

        conditions = []
        if batch_id:
            conditions.append(NormalizedEventORM.batch_id == batch_id)
        if source_type:
            conditions.append(NormalizedEventORM.source_type == _enum_value(source_type))
        if risk_domain:
            conditions.append(NormalizedEventORM.risk_domain == _enum_value(risk_domain))
        if action:
            conditions.append(NormalizedEventORM.action == _enum_value(action))
        if q:
            keyword = f"%{q.strip()}%"
            conditions.append(
                or_(
                    NormalizedEventORM.raw_log.like(keyword),
                    NormalizedEventORM.resource_target.like(keyword),
                    NormalizedEventORM.actor_user.like(keyword),
                    NormalizedEventORM.actor_process.like(keyword),
                    NormalizedEventORM.host.like(keyword),
                    NormalizedEventORM.source_ip.like(keyword),
                )
            )

        base = select(NormalizedEventORM)
        count_stmt = select(func.count()).select_from(NormalizedEventORM)
        if conditions:
            base = base.where(*conditions)
            count_stmt = count_stmt.where(*conditions)

        total = int(self._session.scalar(count_stmt) or 0)
        rows = self._session.scalars(
            base.order_by(NormalizedEventORM.timestamp, NormalizedEventORM.event_id)
            .offset((page - 1) * page_size)
            .limit(page_size)
        ).all()
        return list(rows), total


__all__ = ["EventRepository", "to_domain_event", "to_event_orm"]
