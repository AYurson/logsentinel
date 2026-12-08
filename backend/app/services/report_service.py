"""审计报告导出服务：Jinja2 渲染 Markdown / HTML 双格式审计报告。

对齐 ``docs/plan-phase3.md`` 第 2 节与 ``frontend/src/types/api.ts`` 的
``ReportFormat``（``markdown`` / ``html``）。模板位于 ``backend/app/templates``
（Task B 产出），本服务只负责组织上下文变量并渲染（``copy`` 契约严格固定）。

上下文变量：``title, generated_at, scope_label, security_score, summary, batches,
incidents, standalone_alerts``。无数据时也应正常渲染空态报告（空列表 / 零计数），
仅在显式指定不存在的 ``incident_id`` 时抛 ``LookupError``。
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any, Sequence

from jinja2 import Environment, FileSystemLoader, select_autoescape

from app.core.config import get_settings
from app.domain.models import utcnow
from app.repositories.alert_repo import AlertRepository
from app.repositories.batch_repo import BatchRepository
from app.repositories.incident_repo import IncidentRepository
from app.repositories.orm_models import AlertORM, IncidentORM, IngestBatchORM, NormalizedEventORM

# backend/app/services/report_service.py -> backend/
BACKEND_DIR = Path(__file__).resolve().parents[2]
TEMPLATES_DIR = BACKEND_DIR / "app" / "templates"

VALID_FORMATS = ("markdown", "html")

#: 高危级别集合（用于统计 high_severity_incidents）。
_HIGH_SEVERITY = frozenset({"high", "critical"})


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if isinstance(value, datetime) else None


class ReportService:
    """导出全量 / 批次 / 单事件的 Markdown 或 HTML 审计报告。"""

    def __init__(self, session) -> None:
        self._session = session
        self._alert_repo = AlertRepository(session)
        self._incident_repo = IncidentRepository(session)
        self._batch_repo = BatchRepository(session)

    def export_report(
        self,
        fmt: str,
        batch_id: str | None = None,
        incident_id: str | None = None,
    ) -> tuple[str, str, str]:
        """渲染审计报告，返回 ``(content, media_type, filename)``。

        Raises:
            ValueError: ``fmt`` 不在 ``{markdown, html}``。
            LookupError: 指定的 ``incident_id`` 不存在。
        """
        normalized = (fmt or "").strip().lower()
        if normalized not in VALID_FORMATS:
            raise ValueError(f"不支持的导出格式: {fmt!r}（应为 {list(VALID_FORMATS)}）")

        context = self._build_context(batch_id=batch_id, incident_id=incident_id)
        environment = Environment(
            loader=FileSystemLoader(str(TEMPLATES_DIR)),
            autoescape=select_autoescape(["html"]),
        )
        template_name = "report.md.j2" if normalized == "markdown" else "report.html.j2"
        template = environment.get_template(template_name)
        content = template.render(**context)

        if normalized == "markdown":
            media_type = "text/markdown; charset=utf-8"
            extension = "md"
        else:
            media_type = "text/html; charset=utf-8"
            extension = "html"
        filename = f"logsentinel-audit-{utcnow().strftime('%Y%m%d%H%M%S')}.{extension}"
        return content, media_type, filename

    # ------------------------------------------------------------------ 上下文构建

    def _build_context(
        self,
        *,
        batch_id: str | None,
        incident_id: str | None,
    ) -> dict[str, Any]:
        incidents_orm, batches_orm, scope_label = self._resolve_scope(batch_id, incident_id)

        incident_contexts: list[dict[str, Any]] = []
        incident_alert_rows: list[AlertORM] = []
        for incident in incidents_orm:
            alerts = self._alert_repo.list_by_incident(incident.incident_id)
            incident_alert_rows.extend(alerts)
            evidence = self._collect_incident_evidence(alerts)
            incident_contexts.append(self._incident_context(incident, alerts, evidence))

        standalone_contexts: list[dict[str, Any]] = []
        standalone_rows: list[AlertORM] = []
        if incident_id is None:
            for batch in batches_orm:
                for alert in self._alert_repo.list_by_batch(batch.batch_id):
                    if alert.incident_id is None:
                        standalone_rows.append(alert)
                        standalone_contexts.append(self._standalone_context(alert))

        counted_alerts = incident_alert_rows + standalone_rows
        total_events = sum(int(batch.total_events or 0) for batch in batches_orm)
        security_alerts = sum(1 for alert in counted_alerts if alert.risk_domain == "security")
        privacy_alerts = sum(1 for alert in counted_alerts if alert.risk_domain == "privacy")
        high_severity_incidents = sum(
            1 for incident in incidents_orm if incident.severity in _HIGH_SEVERITY
        )
        security_score = self._security_score(
            security_alerts=security_alerts,
            privacy_alerts=privacy_alerts,
            high_severity_incidents=high_severity_incidents,
        )

        return {
            "title": f"{get_settings().app_name} 安全与隐私审计报告",
            "generated_at": _iso(utcnow()),
            "scope_label": scope_label,
            "security_score": security_score,
            "summary": {
                "total_events": total_events,
                "total_alerts": len(counted_alerts),
                "security_alerts": security_alerts,
                "privacy_alerts": privacy_alerts,
                "total_incidents": len(incidents_orm),
                "high_severity_incidents": high_severity_incidents,
            },
            "batches": [self._batch_context(batch) for batch in batches_orm],
            "incidents": incident_contexts,
            "standalone_alerts": standalone_contexts,
        }

    def _resolve_scope(
        self,
        batch_id: str | None,
        incident_id: str | None,
    ) -> tuple[list[IncidentORM], list[IngestBatchORM], str]:
        """确定报告范围内的攻击链 / 批次 / 作用域标签。"""
        if incident_id is not None:
            incident = self._incident_repo.get(incident_id)
            if incident is None:
                raise LookupError(f"攻击链不存在: {incident_id!r}")
            batch = self._batch_repo.get(incident.batch_id)
            batches = [batch] if batch is not None else []
            return [incident], batches, f"事件：{incident.title}"

        if batch_id is not None:
            batch = self._batch_repo.get(batch_id)
            batches = [batch] if batch is not None else []
            incidents = self._incident_repo.list_filtered(batch_id=batch_id)
            label = f"批次：{batch.name}" if batch is not None else f"批次：{batch_id}"
            return incidents, batches, label

        return self._incident_repo.list_filtered(), self._batch_repo.list_all(), "全量审计"

    @staticmethod
    def _security_score(
        *,
        security_alerts: int,
        privacy_alerts: int,
        high_severity_incidents: int,
    ) -> int:
        """综合安全评分（0–100，越高越安全）的确定性估算。"""
        penalty = security_alerts * 3 + privacy_alerts * 2 + high_severity_incidents * 8
        return max(0, min(100, 100 - penalty))

    # ------------------------------------------------------------------ 子上下文

    @staticmethod
    def _batch_context(batch: IngestBatchORM) -> dict[str, Any]:
        return {
            "batch_id": batch.batch_id,
            "name": batch.name,
            "mode": batch.mode,
            "platform": batch.platform,
            "status": batch.status,
            "total_events": int(batch.total_events or 0),
            "total_alerts": int(batch.total_alerts or 0),
            "created_at": _iso(batch.created_at),
            "completed_at": _iso(batch.completed_at),
        }

    @classmethod
    def _incident_context(
        cls,
        incident: IncidentORM,
        alerts: Sequence[AlertORM],
        evidence: list[dict[str, Any]],
    ) -> dict[str, Any]:
        return {
            "incident_id": incident.incident_id,
            "title": incident.title,
            "risk_domain": incident.risk_domain,
            "severity": incident.severity,
            "status": incident.status,
            "host": incident.host,
            "stages": list(incident.stages_json or []),
            "summary": incident.summary,
            "first_seen": _iso(incident.first_seen),
            "last_seen": _iso(incident.last_seen),
            "analysis_source": incident.analysis_source,
            "analysis_markdown": incident.analysis_markdown,
            "alerts": [cls._alert_context(alert) for alert in alerts],
            "evidence": evidence,
            "remediations": cls._collect_remediations(alerts),
        }

    @staticmethod
    def _alert_context(alert: AlertORM) -> dict[str, Any]:
        return {
            "alert_id": alert.alert_id,
            "batch_id": alert.batch_id,
            "rule_id": alert.rule_id,
            "incident_id": alert.incident_id,
            "title": alert.title,
            "risk_domain": alert.risk_domain,
            "severity": alert.severity,
            "stage": alert.stage,
            "status": alert.status,
            "host": alert.host,
            "actor_summary": alert.actor_summary,
            "target_summary": alert.target_summary,
            "first_seen": _iso(alert.first_seen),
            "last_seen": _iso(alert.last_seen),
            "event_count": int(alert.event_count or 0),
            "detail": dict(alert.detail_json or {}),
        }

    @staticmethod
    def _standalone_context(alert: AlertORM) -> dict[str, Any]:
        detail = dict(alert.detail_json or {})
        return {
            "alert_id": alert.alert_id,
            "rule_id": alert.rule_id,
            "title": alert.title,
            "risk_domain": alert.risk_domain,
            "severity": alert.severity,
            "stage": alert.stage,
            "host": alert.host,
            "actor_summary": alert.actor_summary,
            "target_summary": alert.target_summary,
            "first_seen": _iso(alert.first_seen),
            "event_count": int(alert.event_count or 0),
            "description": detail.get("description", ""),
            "remediations": list(detail.get("remediation", []) or []),
        }

    def _collect_incident_evidence(self, alerts: Sequence[AlertORM]) -> list[dict[str, Any]]:
        """汇总一条攻击链下全部告警的证据行（按 ``(alert, event)`` 去重，按时间升序）。"""
        seen: set[tuple[str, str]] = set()
        collected: list[tuple[NormalizedEventORM, str]] = []
        for alert in alerts:
            for event in self._alert_repo.get_evidence_events(alert.alert_id):
                key = (alert.alert_id, event.event_id)
                if key in seen:
                    continue
                seen.add(key)
                collected.append((event, alert.alert_id))
        collected.sort(key=lambda pair: (pair[0].timestamp, pair[0].event_id))
        return [self._evidence_context(event, alert_id) for event, alert_id in collected]

    @staticmethod
    def _evidence_context(event: NormalizedEventORM, alert_id: str) -> dict[str, Any]:
        highlights: list[str] = []
        for value in (event.source_ip, event.resource_target, event.actor_process, event.actor_user):
            if value and value not in highlights:
                highlights.append(value)
        return {
            "event_id": event.event_id,
            "alert_id": alert_id,
            "timestamp": _iso(event.timestamp),
            "source_type": event.source_type,
            "line_number": int(event.line_number or 0),
            "raw_log": event.raw_log,
            "highlights": highlights,
        }

    @staticmethod
    def _collect_remediations(alerts: Sequence[AlertORM]) -> list[str]:
        seen: set[str] = set()
        result: list[str] = []
        for alert in alerts:
            detail = dict(alert.detail_json or {})
            for item in detail.get("remediation", []) or []:
                text = str(item).strip()
                if text and text not in seen:
                    seen.add(text)
                    result.append(text)
        return result


__all__ = ["BACKEND_DIR", "ReportService", "TEMPLATES_DIR", "VALID_FORMATS"]
