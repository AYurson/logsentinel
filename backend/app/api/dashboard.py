"""仪表盘聚合路由：``GET /api/v1/dashboard/overview``。

单次请求内用 3 条只读查询（事件 / 告警 / 攻击链）完成全部统计，不留 N+1：

1. 事件维度：``total_events`` / ``top_source_ips`` / ``top_sensitive_resources`` /
   ``source_distribution``；
2. 告警维度：``security_alerts`` / ``privacy_alerts`` / ``timeline``；
3. 攻击链维度：``high_severity_incidents``（``severity in ('high','critical')``）。

``security_score`` 与 :class:`app.services.report_service.ReportService` 使用同一公式
（``100 - 安全告警×3 - 隐私告警×2 - 高危事件×8``，下限 0、上限 100），保证仪表盘与导出
报告的评分口径一致：空库 / 零告警 = 100。
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Sequence

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.domain.models import utcnow
from app.repositories.orm_models import AlertORM, IncidentORM, NormalizedEventORM
from app.schemas.api import (
    DashboardOverviewSchema,
    SourceShareSchema,
    TimelinePointSchema,
    TopSensitiveResourceSchema,
    TopSourceIpSchema,
)

router = APIRouter(tags=["dashboard"])

#: 计入「高危事件」的等级集合。
_HIGH_SEVERITY = frozenset({"high", "critical"})

#: 风险域合并优先级（数值越大越优先暴露）。
_RISK_PRIORITY: dict[str, int] = {"neutral": 0, "security": 1, "privacy": 2}

#: 即便 ``risk_domain == neutral`` 也应计入敏感资源的资源类型。
_SENSITIVE_RESOURCE_TYPES = frozenset({"file", "device"})

#: 时间桶候选阶梯（秒）：从 1 分钟到 1 天，按跨度自适应挑选。
_BUCKET_LADDER: tuple[int, ...] = (60, 300, 900, 1800, 3600, 10800, 21600, 43200, 86400)

#: 时间桶数量上限（避免长跨度打出上千个点）。
_MAX_BUCKETS = 48

#: Top 榜单长度。
_TOP_N = 8


# ---------------------------------------------------------------------------
# 内部工具
# ---------------------------------------------------------------------------


def _as_utc(value: datetime) -> datetime:
    """SQLite 读回的时间戳可能丢失时区，统一按 UTC 解释。"""
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _merge_risk(current: str, incoming: str | None) -> str:
    """按 ``privacy > security > neutral`` 合并风险域。"""
    if not incoming:
        return current
    if _RISK_PRIORITY.get(incoming, 0) > _RISK_PRIORITY.get(current, 0):
        return incoming
    return current


def _security_score(
    *,
    security_alerts: int,
    privacy_alerts: int,
    high_severity_incidents: int,
) -> int:
    """综合安全评分（0–100，越高越安全；空库 / 零告警 = 100）。"""
    penalty = security_alerts * 3 + privacy_alerts * 2 + high_severity_incidents * 8
    return max(0, min(100, 100 - penalty))


def _event_scope(batch_id: str | None) -> Any:
    """事件列查询的过滤条件。"""
    return NormalizedEventORM.batch_id == batch_id if batch_id else None


def _event_rows(session: Session, batch_id: str | None) -> list[Any]:
    """一次性取出统计所需的 6 个事件列。"""
    stmt = select(
        NormalizedEventORM.timestamp,
        NormalizedEventORM.source_type,
        NormalizedEventORM.risk_domain,
        NormalizedEventORM.source_ip,
        NormalizedEventORM.resource_type,
        NormalizedEventORM.resource_target,
    )
    condition = _event_scope(batch_id)
    if condition is not None:
        stmt = stmt.where(condition)
    return list(session.execute(stmt).all())


def _alert_rows(session: Session, batch_id: str | None) -> list[Any]:
    """取出统计所需的告警列（时间 + 风险域）。"""
    stmt = select(AlertORM.first_seen, AlertORM.risk_domain)
    if batch_id:
        stmt = stmt.where(AlertORM.batch_id == batch_id)
    return list(session.execute(stmt).all())


def _incident_severities(session: Session, batch_id: str | None) -> list[str]:
    """取出攻击链的威胁等级列表。"""
    stmt = select(IncidentORM.severity)
    if batch_id:
        stmt = stmt.where(IncidentORM.batch_id == batch_id)
    return [str(severity or "medium") for severity in session.scalars(stmt).all()]


def _choose_bucket_seconds(moments: Sequence[datetime]) -> int:
    """按时间跨度挑选时间桶宽度，使桶数不超过 ``_MAX_BUCKETS``。"""
    if len(moments) < 2:
        return 3600
    ordered = sorted(_as_utc(moment) for moment in moments)
    span = (ordered[-1] - ordered[0]).total_seconds()
    for step in _BUCKET_LADDER:
        if span / step <= _MAX_BUCKETS:
            return step
    return _BUCKET_LADDER[-1]


def _bucket_start(moment: datetime, bucket_seconds: int) -> datetime:
    """把时间点下取整到桶起点（UTC）。"""
    epoch = int(_as_utc(moment).timestamp())
    floored = epoch - (epoch % bucket_seconds)
    return datetime.fromtimestamp(floored, tz=timezone.utc)


def _timeline(alert_rows: Sequence[Any], event_rows: Sequence[Any]) -> list[TimelinePointSchema]:
    """按时间桶聚合 security / privacy 计数。

    口径：作用域内存在告警时统计告警（告警时间 ``first_seen``），否则退化为统计事件
    （事件时间 ``timestamp``）——空库 / 纯基线批次也能画出有意义的曲线。
    """
    points: list[tuple[datetime, str]] = []
    if alert_rows:
        points = [(row.first_seen, row.risk_domain) for row in alert_rows if row.first_seen]
    else:
        points = [(row.timestamp, row.risk_domain) for row in event_rows if row.timestamp]
    points = [
        (moment, domain) for moment, domain in points if domain in ("security", "privacy")
    ]
    if not points:
        return []

    bucket_seconds = _choose_bucket_seconds([moment for moment, _ in points])
    buckets: dict[datetime, dict[str, int]] = defaultdict(
        lambda: {"security": 0, "privacy": 0}
    )
    for moment, domain in points:
        buckets[_bucket_start(moment, bucket_seconds)][domain] += 1

    return [
        TimelinePointSchema(
            timestamp=start, security=counts["security"], privacy=counts["privacy"]
        )
        for start, counts in sorted(buckets.items())
    ]


def _top_source_ips(event_rows: Sequence[Any]) -> list[TopSourceIpSchema]:
    """聚合带 ``source_ip`` 的事件来源 IP，按出现次数取 Top 8。"""
    stats: dict[str, dict[str, Any]] = {}
    for row in event_rows:
        if not row.source_ip:
            continue
        entry = stats.setdefault(
            row.source_ip, {"count": 0, "risk_domain": "neutral", "last_seen": None}
        )
        entry["count"] += 1
        entry["risk_domain"] = _merge_risk(entry["risk_domain"], row.risk_domain)
        if row.timestamp is not None and (
            entry["last_seen"] is None or _as_utc(row.timestamp) > _as_utc(entry["last_seen"])
        ):
            entry["last_seen"] = row.timestamp

    ordered = sorted(stats.items(), key=lambda item: (-item[1]["count"], item[0]))[:_TOP_N]
    return [
        TopSourceIpSchema(
            source_ip=source_ip,
            count=int(entry["count"]),
            risk_domain=entry["risk_domain"],
            last_seen=entry["last_seen"],
        )
        for source_ip, entry in ordered
    ]


def _top_sensitive_resources(event_rows: Sequence[Any]) -> list[TopSensitiveResourceSchema]:
    """聚合高价值受访敏感资源（优先隐私文件、采集设备、敏感权限与高危敏感命令），取 Top 8。

    避免常规 SSH 登录账号名（``resource_type='account'``）淹没真正受访的敏感文件与设备；
    仅当作用域内无任何文件/设备/权限/敏感命令目标时，才回退展示账号类目标。
    """
    primary_types = {"file", "device", "permission"}
    sensitive_cmd_keywords = ("/etc/shadow", "/etc/sudoers", ".ssh/", "media-syncd", "Documents")

    primary_stats: dict[tuple[str, str], dict[str, Any]] = {}
    fallback_stats: dict[tuple[str, str], dict[str, Any]] = {}

    for row in event_rows:
        target = row.resource_target
        if not target:
            continue
        resource_type = row.resource_type or "host"
        domain = row.risk_domain or "neutral"

        is_primary = (
            (resource_type in primary_types and domain != "neutral")
            or (
                resource_type == "process"
                and any(keyword in target for keyword in sensitive_cmd_keywords)
            )
        )
        if is_primary:
            entry = primary_stats.setdefault(
                (target, resource_type), {"count": 0, "risk_domain": "neutral"}
            )
            entry["count"] += 1
            entry["risk_domain"] = _merge_risk(entry["risk_domain"], domain)
        elif resource_type in primary_types or domain != "neutral":
            entry = fallback_stats.setdefault(
                (target, resource_type), {"count": 0, "risk_domain": "neutral"}
            )
            entry["count"] += 1
            entry["risk_domain"] = _merge_risk(entry["risk_domain"], domain)

    chosen = primary_stats if primary_stats else fallback_stats
    ordered = sorted(
        chosen.items(),
        key=lambda item: (
            0 if item[1]["risk_domain"] == "privacy" else (1 if item[1]["risk_domain"] == "security" else 2),
            -item[1]["count"],
            item[0][0],
            item[0][1],
        ),
    )[:_TOP_N]
    return [
        TopSensitiveResourceSchema(
            resource_target=target,
            resource_type=resource_type,
            risk_domain=entry["risk_domain"],
            count=int(entry["count"]),
        )
        for (target, resource_type), entry in ordered
    ]


def _source_distribution(
    event_rows: Sequence[Any], total_events: int
) -> list[SourceShareSchema]:
    """按 ``source_type`` 统计数量与占比（``ratio`` 为 0–1 浮点）。"""
    counts: dict[str, int] = {}
    for row in event_rows:
        source_type = row.source_type or "syslog"
        counts[source_type] = counts.get(source_type, 0) + 1

    return [
        SourceShareSchema(
            source_type=source_type,
            count=count,
            ratio=(count / total_events if total_events else 0.0),
        )
        for source_type, count in sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    ]


# ---------------------------------------------------------------------------
# 路由
# ---------------------------------------------------------------------------


@router.get("/dashboard/overview", response_model=DashboardOverviewSchema)
def dashboard_overview(
    batch_id: str | None = None,
    session: Session = Depends(get_db),
) -> DashboardOverviewSchema:
    """返回仪表盘总览：计数、安全评分、时间线、Top 榜与来源分布。

    ``batch_id`` 为空时统计全部批次。
    """
    event_rows = _event_rows(session, batch_id)
    alert_rows = _alert_rows(session, batch_id)
    incident_severities = _incident_severities(session, batch_id)

    total_events = len(event_rows)
    security_alerts = sum(1 for row in alert_rows if row.risk_domain == "security")
    privacy_alerts = sum(1 for row in alert_rows if row.risk_domain == "privacy")
    high_severity_incidents = sum(
        1 for severity in incident_severities if severity in _HIGH_SEVERITY
    )

    return DashboardOverviewSchema(
        batch_id=batch_id,
        security_score=_security_score(
            security_alerts=security_alerts,
            privacy_alerts=privacy_alerts,
            high_severity_incidents=high_severity_incidents,
        ),
        total_events=total_events,
        security_alerts=security_alerts,
        privacy_alerts=privacy_alerts,
        high_severity_incidents=high_severity_incidents,
        timeline=_timeline(alert_rows, event_rows),
        top_source_ips=_top_source_ips(event_rows),
        top_sensitive_resources=_top_sensitive_resources(event_rows),
        source_distribution=_source_distribution(event_rows, total_events),
        generated_at=utcnow(),
    )


__all__ = ["router"]
