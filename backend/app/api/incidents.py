"""攻击链与告警路由：列表 / 详情 / 图谱 / 状态流转 / LLM 研判。

详情接口一次取全「告警 → 证据事件」，时间线（``timeline``）与证据行（``evidence``）
共用同一份证据集合，避免逐告警重复查库：

* ``timeline``：按告警 ``first_seen`` 升序，``source_type`` 取该告警首条证据事件的来源，
  无证据时回退告警 ``detail_json.source_type``（规则引擎构造告警时必写该键）；
* ``evidence``：按 ``(alert_id, event_id)`` 去重后按事件时间升序，``highlights`` 依次取
  ``source_ip`` / ``resource_target`` / ``actor_process`` / ``actor_user`` 的非空值。

``alerts`` 表仅由 ``AlertRepository`` 支持「按批次」或「按攻击链」两种取法，因此
``GET /alerts`` 在本模块内直接按过滤条件下推一条 count + 一条分页查询。
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Sequence

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.repositories.alert_repo import AlertRepository
from app.repositories.incident_repo import IncidentRepository
from app.repositories.orm_models import (
    AlertORM,
    IncidentORM,
    IncidentRemediationORM,
    NormalizedEventORM,
)
from app.repositories.remediation_repo import RemediationRepository
from app.schemas.api import (
    AgentRemediationSchema,
    AlertSchema,
    AttackChainStepSchema,
    EvidenceLineSchema,
    IncidentAnalysisSchema,
    IncidentDetailSchema,
    IncidentGraphSchema,
    IncidentSchema,
    IncidentStatusUpdate,
    PaginatedResponse,
    RemediationStepSchema,
)
from app.services.analyst_service import AnalystService
from app.services.graph_service import IncidentGraphService

router = APIRouter(tags=["incidents"])

#: 证据高亮字段候选顺序（与报告导出口径一致）。
_HIGHLIGHT_FIELDS: tuple[str, ...] = (
    "source_ip",
    "resource_target",
    "actor_process",
    "actor_user",
)

#: 无证据事件时的来源类型兜底（告警 ``detail_json`` 缺键时的最后防线）。
_FALLBACK_SOURCE_TYPE = "syslog"


# ---------------------------------------------------------------------------
# 内部工具
# ---------------------------------------------------------------------------


def _as_utc(value: datetime) -> datetime:
    """SQLite 读回的时间戳可能丢失时区，统一按 UTC 解释。"""
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _alert_schema(alert: AlertORM) -> AlertSchema:
    """ORM 告警 → 契约 Schema（可空字符串列兜底为空串）。"""
    return AlertSchema(
        alert_id=alert.alert_id,
        batch_id=alert.batch_id,
        rule_id=alert.rule_id or "",
        incident_id=alert.incident_id,
        title=alert.title,
        risk_domain=alert.risk_domain,
        severity=alert.severity,
        stage=alert.stage,
        status=alert.status,
        host=alert.host or "",
        actor_summary=alert.actor_summary or "",
        target_summary=alert.target_summary or "",
        first_seen=alert.first_seen,
        last_seen=alert.last_seen,
        event_count=int(alert.event_count or 0),
        detail=dict(alert.detail_json or {}),
    )


def _remediation_schema(row: IncidentRemediationORM) -> AgentRemediationSchema:
    return AgentRemediationSchema(
        remediation_id=row.remediation_id,
        incident_id=row.incident_id,
        source=row.source or "mcp_agent",
        agent_name=row.agent_name or "external-agent",
        priority=row.priority or "high",  # type: ignore[arg-type]
        summary=row.summary or "",
        steps=[
            RemediationStepSchema.model_validate(step)
            for step in (row.steps_json or [])
        ],
        verification_steps=[str(item) for item in (row.verification_steps_json or [])],
        proposed_status=row.proposed_status,  # type: ignore[arg-type]
        created_at=row.created_at,
    )


def _incident_schema(
    incident: IncidentORM,
    alerts: Sequence[AlertORM],
    *,
    remediation_count: int = 0,
) -> IncidentSchema:
    """ORM 攻击链 + 其告警 → 契约 Schema（``alert_count`` / ``rule_ids`` 现算）。"""
    return IncidentSchema(
        incident_id=incident.incident_id,
        batch_id=incident.batch_id,
        title=incident.title,
        risk_domain=incident.risk_domain,
        severity=incident.severity,
        status=incident.status,
        host=incident.host or "",
        stages=[str(stage) for stage in (incident.stages_json or [])],
        summary=incident.summary or "",
        alert_count=len(alerts),
        remediation_count=remediation_count,
        rule_ids=sorted({alert.rule_id for alert in alerts if alert.rule_id}),
        analysis_source=incident.analysis_source,
        analysis_markdown=incident.analysis_markdown,
        first_seen=incident.first_seen,
        last_seen=incident.last_seen,
        updated_at=incident.updated_at,
    )


def _highlights(event: NormalizedEventORM) -> list[str]:
    """证据行高亮子串（去重保序，剔除空值）。"""
    result: list[str] = []
    for field in _HIGHLIGHT_FIELDS:
        value = getattr(event, field, None)
        if value and value not in result:
            result.append(str(value))
    return result


def _ordered_alerts(alerts: Sequence[AlertORM]) -> list[AlertORM]:
    """按首次出现时间升序排列告警（还原攻击时间线）。"""
    return sorted(alerts, key=lambda alert: (_as_utc(alert.first_seen), alert.alert_id))


def _evidence_pairs(
    alert_repo: AlertRepository, alerts: Sequence[AlertORM]
) -> list[tuple[AlertORM, NormalizedEventORM]]:
    """收集 ``(告警, 证据事件)`` 对（每告警内按事件时间升序）。"""
    pairs: list[tuple[AlertORM, NormalizedEventORM]] = []
    for alert in alerts:
        for event in alert_repo.get_evidence_events(alert.alert_id):
            pairs.append((alert, event))
    return pairs


def _timeline(
    alerts: Sequence[AlertORM],
    pairs: Sequence[tuple[AlertORM, NormalizedEventORM]],
) -> list[AttackChainStepSchema]:
    """把告警序列转成按时间升序的跨日志攻击链。"""
    events_by_alert: dict[str, list[NormalizedEventORM]] = {}
    for alert, event in pairs:
        events_by_alert.setdefault(alert.alert_id, []).append(event)

    steps: list[AttackChainStepSchema] = []
    for alert in alerts:
        events = events_by_alert.get(alert.alert_id, [])
        detail = dict(alert.detail_json or {})
        source_type = (
            events[0].source_type
            if events
            else (detail.get("source_type") or _FALLBACK_SOURCE_TYPE)
        )
        event_ids = [event.event_id for event in events] or [
            str(item) for item in detail.get("event_ids") or []
        ]
        steps.append(
            AttackChainStepSchema(
                alert_id=alert.alert_id,
                rule_id=alert.rule_id or "",
                stage=alert.stage,
                title=alert.title,
                timestamp=alert.first_seen,
                source_type=source_type,
                risk_domain=alert.risk_domain,
                severity=alert.severity,
                host=alert.host or "",
                actor=alert.actor_summary or None,
                target=alert.target_summary or None,
                event_ids=event_ids,
            )
        )
    return steps


def _evidence_lines(
    pairs: Sequence[tuple[AlertORM, NormalizedEventORM]],
) -> list[EvidenceLineSchema]:
    """生成证据行（``(alert_id, event_id)`` 去重，按事件时间升序）。"""
    ordered = sorted(
        pairs,
        key=lambda pair: (_as_utc(pair[1].timestamp), pair[1].event_id, pair[0].alert_id),
    )
    seen: set[tuple[str, str]] = set()
    lines: list[EvidenceLineSchema] = []
    for alert, event in ordered:
        key = (alert.alert_id, event.event_id)
        if key in seen:
            continue
        seen.add(key)
        lines.append(
            EvidenceLineSchema(
                event_id=event.event_id,
                alert_id=alert.alert_id,
                timestamp=event.timestamp,
                source_type=event.source_type,
                line_number=int(event.line_number or 0),
                raw_log=event.raw_log or "",
                highlights=_highlights(event),
            )
        )
    return lines


def _require_incident(session: Session, incident_id: str) -> IncidentORM:
    """取攻击链；不存在 404。"""
    incident = IncidentRepository(session).get(incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail=f"攻击链不存在: {incident_id}")
    return incident


def _count_incidents(
    session: Session,
    batch_id: str | None,
    risk_domain: str | None,
    severity: str | None,
    status: str | None,
) -> int:
    """与 ``IncidentRepository.list_filtered`` 同条件的总数查询。"""
    stmt = select(func.count()).select_from(IncidentORM)
    if batch_id:
        stmt = stmt.where(IncidentORM.batch_id == batch_id)
    if risk_domain:
        stmt = stmt.where(IncidentORM.risk_domain == risk_domain)
    if severity:
        stmt = stmt.where(IncidentORM.severity == severity)
    if status:
        stmt = stmt.where(IncidentORM.status == status)
    return int(session.scalar(stmt) or 0)


# ---------------------------------------------------------------------------
# 攻击链
# ---------------------------------------------------------------------------


@router.get("/incidents", response_model=PaginatedResponse[IncidentSchema])
def list_incidents(
    batch_id: str | None = None,
    risk_domain: str | None = None,
    severity: str | None = None,
    status: str | None = None,
    page: int = 1,
    page_size: int = 20,
    session: Session = Depends(get_db),
) -> PaginatedResponse[IncidentSchema]:
    """分页列出攻击链（``first_seen`` 倒序），每条附带 ``alert_count`` 与 ``rule_ids``。"""
    page = max(1, int(page or 1))
    page_size = max(1, int(page_size or 20))

    incident_repo = IncidentRepository(session)
    alert_repo = AlertRepository(session)
    rows = incident_repo.list_filtered(
        batch_id=batch_id,
        risk_domain=risk_domain,
        severity=severity,
        status=status,
        limit=page_size,
        offset=(page - 1) * page_size,
    )
    remediation_counts = RemediationRepository(session).count_by_incident_ids(
        [incident.incident_id for incident in rows]
    )
    items = [
        _incident_schema(
            incident,
            alert_repo.list_by_incident(incident.incident_id),
            remediation_count=remediation_counts.get(incident.incident_id, 0),
        )
        for incident in rows
    ]
    return PaginatedResponse[IncidentSchema](
        items=items,
        total=_count_incidents(session, batch_id, risk_domain, severity, status),
        page=page,
        page_size=page_size,
    )


@router.get("/incidents/{incident_id}", response_model=IncidentDetailSchema)
def get_incident_detail(
    incident_id: str, session: Session = Depends(get_db)
) -> IncidentDetailSchema:
    """返回攻击链全貌：告警清单、按时间升序的攻击链与带高亮的证据原文。"""
    incident = _require_incident(session, incident_id)
    alert_repo = AlertRepository(session)

    alerts = _ordered_alerts(alert_repo.list_by_incident(incident_id))
    pairs = _evidence_pairs(alert_repo, alerts)
    remediations = RemediationRepository(session).list_by_incident(incident_id)
    base = _incident_schema(incident, alerts, remediation_count=len(remediations))

    return IncidentDetailSchema(
        **base.model_dump(),
        alerts=[_alert_schema(alert) for alert in alerts],
        timeline=_timeline(alerts, pairs),
        evidence=_evidence_lines(pairs),
        remediations=[_remediation_schema(row) for row in remediations],
    )


@router.get("/incidents/{incident_id}/graph", response_model=IncidentGraphSchema)
def get_incident_graph(
    incident_id: str, session: Session = Depends(get_db)
) -> IncidentGraphSchema:
    """返回主体-资源关系图谱（IP / 账号 / 进程 / 文件 / 设备）。"""
    try:
        payload = IncidentGraphService(session).build_graph(incident_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return IncidentGraphSchema.model_validate(payload)


@router.patch("/incidents/{incident_id}/status", response_model=IncidentSchema)
def update_incident_status(
    incident_id: str,
    payload: IncidentStatusUpdate,
    session: Session = Depends(get_db),
) -> IncidentSchema:
    """更新处置状态（open / investigating / confirmed / false_positive / resolved）。"""
    incident_repo = IncidentRepository(session)
    try:
        incident = incident_repo.update_status(incident_id, payload.status)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    session.commit()

    alerts = AlertRepository(session).list_by_incident(incident_id)
    remediation_count = RemediationRepository(session).count_by_incident_ids(
        [incident_id]
    ).get(incident_id, 0)
    return _incident_schema(incident, alerts, remediation_count=remediation_count)


@router.post("/incidents/{incident_id}/analyze", response_model=IncidentAnalysisSchema)
def analyze_incident(
    incident_id: str, session: Session = Depends(get_db)
) -> IncidentAnalysisSchema:
    """生成研判（LLM 优先，失败 / 未配置时自动降级为离线模板）。"""
    try:
        payload: dict[str, Any] = AnalystService(session).analyze_incident(incident_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return IncidentAnalysisSchema.model_validate(payload)


# ---------------------------------------------------------------------------
# 告警
# ---------------------------------------------------------------------------


@router.get("/alerts", response_model=PaginatedResponse[AlertSchema])
def list_alerts(
    batch_id: str | None = None,
    incident_id: str | None = None,
    rule_id: str | None = None,
    risk_domain: str | None = None,
    severity: str | None = None,
    page: int = 1,
    page_size: int = 20,
    session: Session = Depends(get_db),
) -> PaginatedResponse[AlertSchema]:
    """分页列出告警（``first_seen`` 倒序），支持批次 / 攻击链 / 规则 / 风险域 / 等级过滤。"""
    page = max(1, int(page or 1))
    page_size = max(1, int(page_size or 20))

    conditions = []
    if batch_id:
        conditions.append(AlertORM.batch_id == batch_id)
    if incident_id:
        conditions.append(AlertORM.incident_id == incident_id)
    if rule_id:
        conditions.append(AlertORM.rule_id == rule_id)
    if risk_domain:
        conditions.append(AlertORM.risk_domain == risk_domain)
    if severity:
        conditions.append(AlertORM.severity == severity)

    base = select(AlertORM)
    count_stmt = select(func.count()).select_from(AlertORM)
    if conditions:
        base = base.where(*conditions)
        count_stmt = count_stmt.where(*conditions)

    total = int(session.scalar(count_stmt) or 0)
    rows = session.scalars(
        base.order_by(AlertORM.first_seen.desc(), AlertORM.alert_id)
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()

    return PaginatedResponse[AlertSchema](
        items=[_alert_schema(alert) for alert in rows],
        total=total,
        page=page,
        page_size=page_size,
    )


__all__ = ["router"]
