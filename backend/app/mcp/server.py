"""LogSentinel MCP 核心协议处理器（零外部依赖，JSON-RPC 2.0）。

支持 Streamable HTTP（``/mcp``）与 Stdio（``python -m app.mcp.stdio``）双传输共用。
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any, Callable

from sqlalchemy.orm import Session

from app import __version__
from app.api.dashboard import dashboard_overview
from app.api.incidents import _evidence_lines, _evidence_pairs, _ordered_alerts, _timeline
from app.core.sse import event_bus
from app.repositories.alert_repo import AlertRepository
from app.repositories.batch_repo import BatchRepository
from app.repositories.event_repo import EventRepository
from app.repositories.incident_repo import VALID_STATUSES, IncidentRepository
from app.repositories.remediation_repo import VALID_PRIORITIES, RemediationRepository
from app.services.analyst_service import AnalystService
from app.services.graph_service import IncidentGraphService
from app.services.report_service import ReportService

SERVER_NAME = "logsentinel-mcp"
SUPPORTED_PROTOCOL_VERSIONS: tuple[str, ...] = ("2025-06-18", "2025-03-26", "2024-11-05")
DEFAULT_PROTOCOL_VERSION = "2025-03-26"

_MAX_EVIDENCE_LINES = 50
_MAX_LOG_PAGE_SIZE = 100
_MAX_INCIDENT_PAGE_SIZE = 50


def _iso_utc(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        return value
    if isinstance(value, datetime):
        dt = value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return str(value)


def _json_dumps(data: Any) -> str:
    return json.dumps(data, ensure_ascii=False, indent=2, default=_iso_utc)


def _error_response(req_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    error: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        error["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": error}


def _ok_response(req_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _tool_text_result(text: str, structured: dict[str, Any] | None = None) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "content": [{"type": "text", "text": text}],
        "isError": False,
    }
    if structured is not None:
        payload["structuredContent"] = structured
    return payload


def _tool_error_result(message: str) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": message}],
        "isError": True,
    }


def _serialize_remediation(row: Any) -> dict[str, Any]:
    return {
        "remediation_id": row.remediation_id,
        "incident_id": row.incident_id,
        "source": row.source,
        "agent_name": row.agent_name,
        "priority": row.priority,
        "summary": row.summary,
        "steps": list(row.steps_json or []),
        "verification_steps": list(row.verification_steps_json or []),
        "proposed_status": row.proposed_status,
        "created_at": _iso_utc(row.created_at),
    }


def _serialize_incident_summary(incident: Any, alert_count: int, remediation_count: int) -> dict[str, Any]:
    return {
        "incident_id": incident.incident_id,
        "batch_id": incident.batch_id,
        "title": incident.title,
        "risk_domain": incident.risk_domain,
        "severity": incident.severity,
        "status": incident.status,
        "host": incident.host or "",
        "stages": [str(stage) for stage in (incident.stages_json or [])],
        "summary": incident.summary or "",
        "alert_count": alert_count,
        "remediation_count": remediation_count,
        "has_analysis": bool(incident.analysis_markdown),
        "analysis_source": incident.analysis_source,
        "first_seen": _iso_utc(incident.first_seen),
        "last_seen": _iso_utc(incident.last_seen),
        "updated_at": _iso_utc(incident.updated_at),
    }


# ---------------------------------------------------------------------------
# Tool implementations
# ---------------------------------------------------------------------------


def _tool_get_audit_overview(session: Session, args: dict[str, Any]) -> dict[str, Any]:
    batch_id = args.get("batch_id") or None
    if batch_id is not None:
        batch_id = str(batch_id).strip() or None
    overview = dashboard_overview(batch_id=batch_id, session=session).model_dump(mode="json")
    batches = BatchRepository(session).list_all(limit=10)
    data = {
        **overview,
        "recent_batches": [
            {
                "batch_id": b.batch_id,
                "name": b.name,
                "mode": b.mode,
                "status": b.status,
                "total_events": int(b.total_events or 0),
                "total_alerts": int(b.total_alerts or 0),
                "created_at": _iso_utc(b.created_at),
            }
            for b in batches
        ],
    }
    return _tool_text_result(_json_dumps(data), data)


def _tool_list_batches(session: Session, args: dict[str, Any]) -> dict[str, Any]:
    limit = max(1, min(100, int(args.get("limit") or 20)))
    batches = BatchRepository(session).list_all(limit=limit)
    items = [
        {
            "batch_id": b.batch_id,
            "name": b.name,
            "mode": b.mode,
            "platform": b.platform,
            "status": b.status,
            "total_events": int(b.total_events or 0),
            "total_alerts": int(b.total_alerts or 0),
            "created_at": _iso_utc(b.created_at),
            "completed_at": _iso_utc(b.completed_at),
        }
        for b in batches
    ]
    data = {"items": items, "count": len(items)}
    return _tool_text_result(_json_dumps(data), data)


def _tool_list_incidents(session: Session, args: dict[str, Any]) -> dict[str, Any]:
    batch_id = str(args["batch_id"]).strip() if args.get("batch_id") else None
    risk_domain = str(args["risk_domain"]).strip() if args.get("risk_domain") else None
    severity = str(args["severity"]).strip() if args.get("severity") else None
    status = str(args["status"]).strip() if args.get("status") else None
    page = max(1, int(args.get("page") or 1))
    page_size = max(1, min(_MAX_INCIDENT_PAGE_SIZE, int(args.get("page_size") or 20)))

    incident_repo = IncidentRepository(session)
    alert_repo = AlertRepository(session)
    remediation_repo = RemediationRepository(session)

    all_matching = incident_repo.list_filtered(
        batch_id=batch_id,
        risk_domain=risk_domain,
        severity=severity,
        status=status,
    )
    total = len(all_matching)
    start = (page - 1) * page_size
    rows = all_matching[start : start + page_size]
    rem_counts = remediation_repo.count_by_incident_ids([item.incident_id for item in rows])

    items = [
        _serialize_incident_summary(
            row,
            len(alert_repo.list_by_incident(row.incident_id)),
            rem_counts.get(row.incident_id, 0),
        )
        for row in rows
    ]
    data = {"items": items, "total": total, "page": page, "page_size": page_size}
    return _tool_text_result(_json_dumps(data), data)


def _tool_get_incident_audit(session: Session, args: dict[str, Any]) -> dict[str, Any]:
    incident_id = str(args.get("incident_id") or "").strip()
    if not incident_id:
        raise ValueError("incident_id 不能为空")

    include_evidence = bool(args.get("include_evidence", True))
    include_graph = bool(args.get("include_graph", False))
    generate_if_missing = bool(args.get("generate_analysis_if_missing", False))

    incident_repo = IncidentRepository(session)
    incident = incident_repo.get(incident_id)
    if incident is None:
        raise LookupError(f"攻击链不存在: {incident_id}")

    generated_meta: dict[str, Any] | None = None
    if generate_if_missing and not incident.analysis_markdown:
        generated_meta = AnalystService(session).analyze_incident(incident_id)
        incident = incident_repo.get(incident_id)
        assert incident is not None

    alert_repo = AlertRepository(session)
    alerts = _ordered_alerts(alert_repo.list_by_incident(incident_id))
    pairs = _evidence_pairs(alert_repo, alerts)
    timeline = [step.model_dump(mode="json") for step in _timeline(alerts, pairs)]
    remediations = [
        _serialize_remediation(row)
        for row in RemediationRepository(session).list_by_incident(incident_id)
    ]

    data: dict[str, Any] = {
        "incident": _serialize_incident_summary(incident, len(alerts), len(remediations)),
        "analysis": {
            "source": incident.analysis_source,
            "markdown": incident.analysis_markdown,
            "model": generated_meta.get("model") if generated_meta else None,
            "degraded_reason": generated_meta.get("degraded_reason") if generated_meta else None,
        },
        "timeline": timeline,
        "alerts": [
            {
                "alert_id": a.alert_id,
                "rule_id": a.rule_id or "",
                "title": a.title,
                "risk_domain": a.risk_domain,
                "severity": a.severity,
                "stage": a.stage,
                "host": a.host or "",
                "actor_summary": a.actor_summary or "",
                "target_summary": a.target_summary or "",
                "first_seen": _iso_utc(a.first_seen),
                "last_seen": _iso_utc(a.last_seen),
                "event_count": int(a.event_count or 0),
                "rule_remediation": list((a.detail_json or {}).get("remediation") or []),
            }
            for a in alerts
        ],
        "remediations": remediations,
    }

    if include_evidence:
        all_lines = _evidence_lines(pairs)
        data["total_evidence_count"] = len(all_lines)
        data["evidence"] = [line.model_dump(mode="json") for line in all_lines[:_MAX_EVIDENCE_LINES]]

    if include_graph:
        data["graph"] = IncidentGraphService(session).build_graph(incident_id)

    return _tool_text_result(_json_dumps(data), data)


def _tool_get_audit_report(session: Session, args: dict[str, Any]) -> dict[str, Any]:
    batch_id = str(args["batch_id"]).strip() if args.get("batch_id") else None
    incident_id = str(args["incident_id"]).strip() if args.get("incident_id") else None
    content, media_type, filename = ReportService(session).export_report(
        "markdown", batch_id=batch_id, incident_id=incident_id
    )
    data = {"filename": filename, "media_type": media_type, "markdown": content}
    return _tool_text_result(content, data)


def _tool_search_logs(session: Session, args: dict[str, Any]) -> dict[str, Any]:
    batch_id = str(args["batch_id"]).strip() if args.get("batch_id") else None
    source_type = str(args["source_type"]).strip() if args.get("source_type") else None
    risk_domain = str(args["risk_domain"]).strip() if args.get("risk_domain") else None
    action = str(args["action"]).strip() if args.get("action") else None
    q = str(args["q"]).strip() if args.get("q") else None
    page = max(1, int(args.get("page") or 1))
    page_size = max(1, min(_MAX_LOG_PAGE_SIZE, int(args.get("page_size") or 30)))

    rows, total = EventRepository(session).search(
        batch_id=batch_id,
        source_type=source_type,
        risk_domain=risk_domain,
        action=action,
        q=q,
        page=page,
        page_size=page_size,
    )
    items = [
        {
            "event_id": r.event_id,
            "batch_id": r.batch_id,
            "timestamp": _iso_utc(r.timestamp),
            "platform": r.platform,
            "source_type": r.source_type,
            "host": r.host,
            "actor_user": r.actor_user,
            "actor_process": r.actor_process,
            "source_ip": r.source_ip,
            "action": r.action,
            "resource_type": r.resource_type,
            "resource_target": r.resource_target,
            "outcome": r.outcome,
            "risk_domain": r.risk_domain,
            "severity_hint": r.severity_hint or "info",
            "line_number": int(r.line_number or 0),
            "raw_log": r.raw_log or "",
        }
        for r in rows
    ]
    data = {"items": items, "total": total, "page": page, "page_size": page_size}
    return _tool_text_result(_json_dumps(data), data)


def _tool_trigger_incident_analysis(session: Session, args: dict[str, Any]) -> dict[str, Any]:
    incident_id = str(args.get("incident_id") or "").strip()
    if not incident_id:
        raise ValueError("incident_id 不能为空")
    result = AnalystService(session).analyze_incident(incident_id)
    incident = IncidentRepository(session).get(incident_id)
    if incident is not None:
        event_bus.publish_sync(
            "incident_updated",
            {
                "incident_id": incident.incident_id,
                "batch_id": incident.batch_id,
                "status": incident.status,
            },
        )
    return _tool_text_result(_json_dumps(result), result)


def _tool_submit_remediation_plan(session: Session, args: dict[str, Any]) -> dict[str, Any]:
    incident_id = str(args.get("incident_id") or "").strip()
    if not incident_id:
        raise ValueError("incident_id 不能为空")

    incident_repo = IncidentRepository(session)
    incident = incident_repo.get(incident_id)
    if incident is None:
        raise LookupError(f"攻击链不存在: {incident_id}")

    summary = str(args.get("summary") or "").strip()
    steps = args.get("steps") or []
    agent_name = str(args.get("agent_name") or "external-agent").strip()
    priority = str(args.get("priority") or "high").strip().lower()
    verification_steps = args.get("verification_steps") or []
    next_status_raw = args.get("next_status")
    next_status = str(next_status_raw).strip().lower() if next_status_raw else None

    if next_status is not None and next_status not in VALID_STATUSES:
        raise ValueError(
            f"非法 next_status: {next_status!r}（应为 {sorted(VALID_STATUSES)}）"
        )

    remediation = RemediationRepository(session).create(
        incident_id,
        summary=summary,
        steps=steps,
        source="mcp_agent",
        agent_name=agent_name,
        priority=priority,
        verification_steps=verification_steps,
        proposed_status=next_status,
    )

    if next_status is not None:
        incident = incident_repo.update_status(incident_id, next_status)

    session.commit()
    event_bus.publish_sync(
        "incident_updated",
        {
            "incident_id": incident.incident_id,
            "batch_id": incident.batch_id,
            "status": incident.status,
            "remediation_id": remediation.remediation_id,
        },
    )

    data = {
        "remediation": _serialize_remediation(remediation),
        "incident_status": incident.status,
    }
    return _tool_text_result(_json_dumps(data), data)


def _tool_update_incident_status(session: Session, args: dict[str, Any]) -> dict[str, Any]:
    incident_id = str(args.get("incident_id") or "").strip()
    status = str(args.get("status") or "").strip().lower()
    if not incident_id:
        raise ValueError("incident_id 不能为空")
    if not status:
        raise ValueError("status 不能为空")

    incident_repo = IncidentRepository(session)
    try:
        incident = incident_repo.update_status(incident_id, status)
    except KeyError as exc:
        raise LookupError(str(exc)) from exc
    session.commit()
    event_bus.publish_sync(
        "incident_updated",
        {
            "incident_id": incident.incident_id,
            "batch_id": incident.batch_id,
            "status": incident.status,
        },
    )
    data = {
        "incident_id": incident.incident_id,
        "batch_id": incident.batch_id,
        "status": incident.status,
        "note": str(args.get("note") or "").strip() or None,
        "updated_at": _iso_utc(incident.updated_at),
    }
    return _tool_text_result(_json_dumps(data), data)


# ---------------------------------------------------------------------------
# Tool / Resource / Prompt registries
# ---------------------------------------------------------------------------


MCP_TOOLS: tuple[dict[str, Any], ...] = (
    {
        "name": "get_audit_overview",
        "title": "审计态势总览",
        "description": "读取当前或指定批次的安全评分、告警统计、高危事件数、Top 攻击源 IP、Top 受访敏感资源与最近批次清单。",
        "access": "read",
        "inputSchema": {
            "type": "object",
            "properties": {
                "batch_id": {"type": "string", "description": "可选：仅统计指定批次 ID"},
            },
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
        "handler": _tool_get_audit_overview,
    },
    {
        "name": "list_batches",
        "title": "日志批次列表",
        "description": "列出最近的日志导入/回放/推送批次及事件与告警统计。",
        "access": "read",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 20},
            },
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
        "handler": _tool_list_batches,
    },
    {
        "name": "list_incidents",
        "title": "事件与攻击链列表",
        "description": "按批次、风险域、严重等级或处置状态筛选安全/隐私事件，并标注是否已有研判和外部修复建议数。",
        "access": "read",
        "inputSchema": {
            "type": "object",
            "properties": {
                "batch_id": {"type": "string"},
                "risk_domain": {"type": "string", "enum": ["security", "privacy", "neutral"]},
                "severity": {"type": "string", "enum": ["info", "low", "medium", "high", "critical"]},
                "status": {"type": "string", "enum": sorted(VALID_STATUSES)},
                "page": {"type": "integer", "minimum": 1, "default": 1},
                "page_size": {"type": "integer", "minimum": 1, "maximum": 50, "default": 20},
            },
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
        "handler": _tool_list_incidents,
    },
    {
        "name": "get_incident_audit",
        "title": "事件审计详情",
        "description": "读取单个事件的完整审计评判、攻击链时间线、关联告警与规则建议、去重后的原始日志证据、可选关系图谱以及已提交的外部修复方案。",
        "access": "read",
        "inputSchema": {
            "type": "object",
            "properties": {
                "incident_id": {"type": "string", "description": "事件 ID（如 inc_...）"},
                "include_evidence": {"type": "boolean", "default": True},
                "include_graph": {"type": "boolean", "default": False},
                "generate_analysis_if_missing": {"type": "boolean", "default": False},
            },
            "required": ["incident_id"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
        "handler": _tool_get_incident_audit,
    },
    {
        "name": "get_audit_report",
        "title": "导出审计报告",
        "description": "获取全局、指定批次或单个事件的完整 Markdown 日志审计报告。",
        "access": "read",
        "inputSchema": {
            "type": "object",
            "properties": {
                "batch_id": {"type": "string"},
                "incident_id": {"type": "string"},
            },
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
        "handler": _tool_get_audit_report,
    },
    {
        "name": "search_logs",
        "title": "原始日志检索",
        "description": "按批次、日志源、风险域、动作或关键字检索日志事件与原始日志行。",
        "access": "read",
        "inputSchema": {
            "type": "object",
            "properties": {
                "batch_id": {"type": "string"},
                "source_type": {"type": "string", "enum": ["auth", "syslog", "auditd", "logcat"]},
                "risk_domain": {"type": "string", "enum": ["security", "privacy", "neutral"]},
                "action": {"type": "string"},
                "q": {"type": "string", "description": "关键字（IP/用户/进程/路径/原始日志）"},
                "page": {"type": "integer", "minimum": 1, "default": 1},
                "page_size": {"type": "integer", "minimum": 1, "maximum": 100, "default": 30},
            },
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
        "handler": _tool_search_logs,
    },
    {
        "name": "trigger_incident_analysis",
        "title": "触发事件研判",
        "description": "为指定事件重新生成研判报告（优先调用平台已配置的 OpenAI 兼容模型，不可用时自动降级为离线模板）。",
        "access": "write",
        "inputSchema": {
            "type": "object",
            "properties": {
                "incident_id": {"type": "string"},
            },
            "required": ["incident_id"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": False},
        "handler": _tool_trigger_incident_analysis,
    },
    {
        "name": "submit_remediation_plan",
        "title": "提交修复方案",
        "description": "将外部 Agent 给出的结构化下一步修复建议写入事件记录（含优先级、命令、风险提示与验证步骤），并可选更新事件处置状态。",
        "access": "write",
        "inputSchema": {
            "type": "object",
            "properties": {
                "incident_id": {"type": "string"},
                "summary": {"type": "string", "description": "修复方案总体结论"},
                "agent_name": {"type": "string", "default": "external-agent"},
                "priority": {
                    "type": "string",
                    "enum": sorted(VALID_PRIORITIES),
                    "default": "high",
                },
                "steps": {
                    "type": "array",
                    "minItems": 1,
                    "description": "有序修复步骤列表",
                    "items": {
                        "type": "object",
                        "properties": {
                            "title": {"type": "string"},
                            "detail": {"type": "string"},
                            "command": {"type": ["string", "null"]},
                            "risk_note": {"type": ["string", "null"]},
                        },
                        "required": ["title"],
                        "additionalProperties": False,
                    },
                },
                "verification_steps": {
                    "type": "array",
                    "items": {"type": "string"},
                    "default": [],
                },
                "next_status": {
                    "type": "string",
                    "enum": sorted(VALID_STATUSES),
                    "description": "可选：同时流转该事件的处置状态",
                },
            },
            "required": ["incident_id", "summary", "steps"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": False},
        "handler": _tool_submit_remediation_plan,
    },
    {
        "name": "update_incident_status",
        "title": "更新事件状态",
        "description": "更新指定事件的处置状态（open / investigating / confirmed / false_positive / resolved）。",
        "access": "write",
        "inputSchema": {
            "type": "object",
            "properties": {
                "incident_id": {"type": "string"},
                "status": {"type": "string", "enum": sorted(VALID_STATUSES)},
                "note": {"type": "string"},
            },
            "required": ["incident_id", "status"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": False},
        "handler": _tool_update_incident_status,
    },
)

_TOOL_MAP: dict[str, dict[str, Any]] = {tool["name"]: tool for tool in MCP_TOOLS}


MCP_RESOURCES: tuple[dict[str, str], ...] = (
    {
        "uri": "logsentinel://overview",
        "name": "审计态势总览",
        "description": "全局安全评分、告警统计、Top 攻击源与敏感资源 JSON",
        "mimeType": "application/json",
    },
    {
        "uri": "logsentinel://batches",
        "name": "日志批次清单",
        "description": "最近导入/回放/推送批次列表 JSON",
        "mimeType": "application/json",
    },
    {
        "uri": "logsentinel://incidents",
        "name": "事件列表",
        "description": "全部安全与隐私攻击链事件摘要 JSON",
        "mimeType": "application/json",
    },
    {
        "uri": "logsentinel://reports/latest.md",
        "name": "最新全量审计报告",
        "description": "全量日志安全与隐私审计报告（Markdown）",
        "mimeType": "text/markdown",
    },
)

MCP_RESOURCE_TEMPLATES: tuple[dict[str, str], ...] = (
    {
        "uriTemplate": "logsentinel://incidents/{incident_id}",
        "name": "单事件审计详情",
        "description": "按 incident_id 读取研判、时间线、证据与修复建议 JSON",
        "mimeType": "application/json",
    },
    {
        "uriTemplate": "logsentinel://reports/incidents/{incident_id}.md",
        "name": "单事件审计报告",
        "description": "按 incident_id 导出 Markdown 审计报告",
        "mimeType": "text/markdown",
    },
)


MCP_PROMPTS: tuple[dict[str, Any], ...] = (
    {
        "name": "audit_incident_and_remediate",
        "description": "读取指定事件的审计评判与原始证据，核查后提交结构化下一步修复方案。",
        "arguments": [
            {
                "name": "incident_id",
                "description": "待核查与修复的事件 ID",
                "required": True,
            }
        ],
    },
    {
        "name": "triage_open_incidents",
        "description": "读取总览与待处置事件，按严重等级给出优先处置与修复计划。",
        "arguments": [
            {
                "name": "batch_id",
                "description": "可选：仅聚焦指定批次",
                "required": False,
            }
        ],
    },
)


def _read_resource(session: Session, uri: str) -> dict[str, Any]:
    if uri == "logsentinel://overview":
        text = _tool_get_audit_overview(session, {})["content"][0]["text"]
        return {"contents": [{"uri": uri, "mimeType": "application/json", "text": text}]}
    if uri == "logsentinel://batches":
        text = _tool_list_batches(session, {"limit": 50})["content"][0]["text"]
        return {"contents": [{"uri": uri, "mimeType": "application/json", "text": text}]}
    if uri == "logsentinel://incidents":
        text = _tool_list_incidents(session, {"page_size": 50})["content"][0]["text"]
        return {"contents": [{"uri": uri, "mimeType": "application/json", "text": text}]}
    if uri == "logsentinel://reports/latest.md":
        content, _, _ = ReportService(session).export_report("markdown")
        return {"contents": [{"uri": uri, "mimeType": "text/markdown", "text": content}]}

    m_report = re.fullmatch(r"logsentinel://reports/incidents/([^/]+)\.md", uri)
    if m_report:
        incident_id = m_report.group(1)
        content, _, _ = ReportService(session).export_report("markdown", incident_id=incident_id)
        return {"contents": [{"uri": uri, "mimeType": "text/markdown", "text": content}]}

    m_incident = re.fullmatch(r"logsentinel://incidents/([^/]+)", uri)
    if m_incident:
        incident_id = m_incident.group(1)
        text = _tool_get_incident_audit(
            session, {"incident_id": incident_id, "include_evidence": True}
        )["content"][0]["text"]
        return {"contents": [{"uri": uri, "mimeType": "application/json", "text": text}]}

    raise LookupError(f"未知资源 URI: {uri}")


def _get_prompt(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    if name == "audit_incident_and_remediate":
        incident_id = str(arguments.get("incident_id") or "").strip()
        if not incident_id:
            raise ValueError("缺少必填参数 incident_id")
        return {
            "description": f"审计事件 {incident_id} 并提交修复方案",
            "messages": [
                {
                    "role": "user",
                    "content": {
                        "type": "text",
                        "text": (
                            f"请先调用 `get_incident_audit`（incident_id={incident_id!r}, "
                            "include_evidence=true, include_graph=true）读取该事件的审计评判、攻击链与原始日志证据。"
                            "如需补充上下文，再调用 `search_logs` 检索同主机相关记录。"
                            "确认风险与根因后，调用 `submit_remediation_plan` 提交下一步修复方案，"
                            "每一步须包含清晰标题、说明、可执行命令（如适用）与风险提示，并提供验证步骤。"
                        ),
                    },
                }
            ],
        }
    if name == "triage_open_incidents":
        batch_id = str(arguments.get("batch_id") or "").strip()
        scope_hint = f"（batch_id={batch_id!r}）" if batch_id else "（全局）"
        return {
            "description": f"分诊待处置事件 {scope_hint}",
            "messages": [
                {
                    "role": "user",
                    "content": {
                        "type": "text",
                        "text": (
                            f"请调用 `get_audit_overview` 与 `list_incidents`（status='open'{', batch_id=' + repr(batch_id) if batch_id else ''}）"
                            "查看当前待处置的安全与隐私事件。按危急 → 高危 → 中危顺序调用 `get_incident_audit` 核查，"
                            "并通过 `submit_remediation_plan` 为高优先级事件提交可执行的下一步修复方案。"
                        ),
                    },
                }
            ],
        }
    raise KeyError(f"未知提示词: {name}")


# ---------------------------------------------------------------------------
# Server dispatcher
# ---------------------------------------------------------------------------


class LogSentinelMcpServer:
    """无状态的 JSON-RPC 2.0 MCP 服务器核心，可被 HTTP 或 Stdio 传输层复用。"""

    def handle_payload(
        self, payload: Any, session: Session
    ) -> dict[str, Any] | list[dict[str, Any]] | None:
        if isinstance(payload, list):
            if not payload:
                return _error_response(None, -32600, "Invalid Request: empty batch")
            responses: list[dict[str, Any]] = []
            for item in payload:
                resp = self._handle_single(item, session)
                if resp is not None:
                    responses.append(resp)
            return responses or None
        return self._handle_single(payload, session)

    def _handle_single(self, request: Any, session: Session) -> dict[str, Any] | None:
        if not isinstance(request, dict) or request.get("jsonrpc") != "2.0":
            req_id = request.get("id") if isinstance(request, dict) else None
            return _error_response(req_id, -32600, "Invalid Request")

        method = request.get("method")
        if not isinstance(method, str) or not method:
            return _error_response(request.get("id"), -32600, "Invalid Request: missing method")

        is_notification = "id" not in request
        req_id = request.get("id")
        params = request.get("params")
        if params is None:
            params = {}
        if not isinstance(params, dict):
            return None if is_notification else _error_response(req_id, -32602, "Invalid params")

        # Notifications do not return responses
        if method in ("notifications/initialized", "notifications/cancelled"):
            return None
        if is_notification and method.startswith("notifications/"):
            return None

        try:
            result = self._dispatch(method, params, session)
        except KeyError as exc:
            return None if is_notification else _error_response(req_id, -32601, f"Method not found: {exc}")
        except LookupError as exc:
            return None if is_notification else _error_response(req_id, -32002, str(exc))
        except ValueError as exc:
            return None if is_notification else _error_response(req_id, -32602, str(exc))
        except Exception as exc:  # noqa: BLE001
            return None if is_notification else _error_response(req_id, -32603, f"Internal error: {exc}")

        if is_notification:
            return None
        return _ok_response(req_id, result)

    def _dispatch(self, method: str, params: dict[str, Any], session: Session) -> Any:
        if method == "initialize":
            requested = str(params.get("protocolVersion") or "").strip()
            negotiated = (
                requested if requested in SUPPORTED_PROTOCOL_VERSIONS else DEFAULT_PROTOCOL_VERSION
            )
            return {
                "protocolVersion": negotiated,
                "capabilities": {
                    "tools": {"listChanged": False},
                    "resources": {"listChanged": False, "subscribe": False},
                    "prompts": {"listChanged": False},
                },
                "serverInfo": {
                    "name": SERVER_NAME,
                    "version": __version__,
                },
                "instructions": (
                    "LogSentinel 提供主机日志安全入侵与隐私侵犯审计评判查询。"
                    "先用 get_audit_overview / list_incidents 定位事件，再用 get_incident_audit 读取评判与原始日志证据，"
                    "最后用 submit_remediation_plan 将结构化下一步修复方案回写到平台。"
                ),
            }

        if method == "ping":
            return {}

        if method == "tools/list":
            return {
                "tools": [
                    {
                        "name": t["name"],
                        "title": t["title"],
                        "description": t["description"],
                        "inputSchema": t["inputSchema"],
                        "annotations": t["annotations"],
                    }
                    for t in MCP_TOOLS
                ]
            }

        if method == "tools/call":
            name = str(params.get("name") or "").strip()
            tool = _TOOL_MAP.get(name)
            if tool is None:
                return _tool_error_result(f"未知工具: {name}")
            arguments = params.get("arguments") or {}
            if not isinstance(arguments, dict):
                return _tool_error_result("arguments 必须是 JSON 对象")
            handler: Callable[[Session, dict[str, Any]], dict[str, Any]] = tool["handler"]
            try:
                return handler(session, arguments)
            except (ValueError, LookupError, KeyError) as exc:
                return _tool_error_result(str(exc))
            except Exception as exc:  # noqa: BLE001
                session.rollback()
                return _tool_error_result(f"执行失败: {exc}")

        if method == "resources/list":
            return {"resources": [dict(item) for item in MCP_RESOURCES]}

        if method == "resources/templates/list":
            return {"resourceTemplates": [dict(item) for item in MCP_RESOURCE_TEMPLATES]}

        if method == "resources/read":
            uri = str(params.get("uri") or "").strip()
            if not uri:
                raise ValueError("缺少必填参数 uri")
            return _read_resource(session, uri)

        if method == "prompts/list":
            return {"prompts": [dict(item) for item in MCP_PROMPTS]}

        if method == "prompts/get":
            name = str(params.get("name") or "").strip()
            arguments = params.get("arguments") or {}
            if not isinstance(arguments, dict):
                raise ValueError("arguments 必须是 JSON 对象")
            try:
                return _get_prompt(name, arguments)
            except KeyError as exc:
                raise ValueError(str(exc)) from exc

        raise KeyError(method)


__all__ = [
    "DEFAULT_PROTOCOL_VERSION",
    "LogSentinelMcpServer",
    "MCP_PROMPTS",
    "MCP_RESOURCES",
    "MCP_RESOURCE_TEMPLATES",
    "MCP_TOOLS",
    "SERVER_NAME",
    "SUPPORTED_PROTOCOL_VERSIONS",
]
