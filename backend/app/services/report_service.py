"""审计报告导出服务：Jinja2 渲染 Markdown / HTML 双格式审计报告。

对齐 ``docs/plan-phase3.md`` 第 2 节与 ``frontend/src/types/api.ts`` 的
``ReportFormat``（``markdown`` / ``html``）。模板位于 ``backend/app/templates``
（Task B 产出），本服务只负责组织上下文变量并渲染（``copy`` 契约严格固定）。

上下文变量：``title, generated_at, scope_label, security_score, summary, batches,
incidents, standalone_alerts``。无数据时也应正常渲染空态报告（空列表 / 零计数），
仅在显式指定不存在的 ``incident_id`` 时抛 ``LookupError``。
"""

from __future__ import annotations

import html
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Sequence

from jinja2 import Environment, FileSystemLoader, select_autoescape

from app.core.config import get_settings
from app.domain.models import utcnow
from app.repositories.alert_repo import AlertRepository
from app.repositories.batch_repo import BatchRepository
from app.repositories.incident_repo import IncidentRepository
from app.repositories.orm_models import (
    AlertORM,
    IncidentORM,
    IncidentRemediationORM,
    IngestBatchORM,
    NormalizedEventORM,
)
from app.repositories.remediation_repo import RemediationRepository

# backend/app/services/report_service.py -> backend/
BACKEND_DIR = Path(__file__).resolve().parents[2]
TEMPLATES_DIR = BACKEND_DIR / "app" / "templates"

VALID_FORMATS = ("markdown", "html")

#: 高危级别集合（用于统计 high_severity_incidents）。
_HIGH_SEVERITY = frozenset({"high", "critical"})

_SEVERITY_LABELS: dict[str, str] = {
    "critical": "危急",
    "high": "高危",
    "medium": "中危",
    "low": "低危",
    "info": "信息",
}
_DOMAIN_LABELS: dict[str, str] = {
    "security": "安全威胁",
    "privacy": "隐私侵犯",
    "neutral": "正常基线",
}
_STATUS_LABELS: dict[str, str] = {
    "open": "待处置",
    "investigating": "调查中",
    "confirmed": "已确认",
    "false_positive": "误报",
    "resolved": "已处置",
}
_MODE_LABELS: dict[str, str] = {
    "upload": "上传",
    "replay": "回放",
    "push": "推送",
}
_BATCH_STATUS_LABELS: dict[str, str] = {
    "pending": "待处理",
    "running": "运行中",
    "completed": "已完成",
    "failed": "失败",
    "stopped": "已停止",
}
_STAGE_LABELS: dict[str, str] = {
    "initial_access": "初始访问",
    "privilege_escalation": "提权",
    "execution": "恶意执行",
    "persistence": "持久化",
    "privacy_collection": "隐私采集",
    "exfiltration": "外传",
}
_ANALYSIS_SOURCE_LABELS: dict[str, str] = {
    "openai_compatible": "AI 研判",
    "template_fallback": "离线模板研判",
}
_PRIORITY_LABELS: dict[str, str] = {
    "immediate": "立即处理",
    "high": "高优先",
    "medium": "中优先",
    "low": "低优先",
}
_PRIORITY_TAG_CLASS: dict[str, str] = {
    "immediate": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
}
_PLATFORM_LABELS: dict[str, str] = {
    "linux": "Linux",
    "android": "Android",
}


def _iso(value: datetime | None) -> str | None:
    if not isinstance(value, datetime):
        return None
    return value.strftime("%Y-%m-%d %H:%M:%S UTC")


def _shift_markdown_headings(markdown_text: str, offset: int = 2) -> str:
    """将 Markdown 正文标题层级下移，避免嵌在报告三级标题下时出现层级倒挂。"""
    if not markdown_text or offset <= 0:
        return markdown_text
    lines = markdown_text.split("\n")
    in_fence = False
    shifted: list[str] = []
    for line in lines:
        stripped = line.lstrip()
        if stripped.startswith("```"):
            in_fence = not in_fence
            shifted.append(line)
            continue
        if not in_fence:
            match = _HEADING_RE.match(stripped)
            if match:
                level = min(6, len(match.group(1)) + offset)
                shifted.append(f"{'#' * level} {match.group(2)}")
                continue
        shifted.append(line)
    return "\n".join(shifted)


# ------------------------------------------------------------------ Markdown 渲染

#: 标题级别 → (标签, class)；``#`` / ``##`` 收敛到 h4，保证能嵌进 Incident 卡片。
_HEADING_TAGS: dict[int, tuple[str, str]] = {
    1: ("h4", "md-h md-h2"),
    2: ("h4", "md-h md-h2"),
    3: ("h5", "md-h md-h3"),
    4: ("h6", "md-h md-h4"),
    5: ("h6", "md-h md-h4"),
    6: ("h6", "md-h md-h4"),
}

_HEADING_RE = re.compile(r"^(#{1,6})\s+(.*)$")
_UNORDERED_ITEM_RE = re.compile(r"^[-*]\s+(.*)$")
_ORDERED_ITEM_RE = re.compile(r"^\d{1,9}[.)]\s+(.*)$")
_HR_RE = re.compile(r"^(?:-{3,}|\*{3,}|_{3,})$")
_TABLE_SEPARATOR_CELL_RE = re.compile(r"^:?-{1,}:?$")
_INLINE_CODE_RE = re.compile(r"`([^`\n]+)`")
_BOLD_RE = re.compile(r"\*\*(.+?)\*\*")
_ITALIC_RE = re.compile(r"(?<!\*)\*(?!\*)([^*\n]+?)(?<!\*)\*(?!\*)")
_CJK_RE = re.compile(r"[\u3000-\u303f\u4e00-\u9fff\uff00-\uffef]")
_INLINE_CODE_SLOT = "\x00md-inline-code-{}\x00"


def render_markdown_to_html(markdown_text: str) -> str:
    """把研判 Markdown 渲染为自包含 HTML 片段（先整体转义，天然免疫 XSS）。

    只覆盖审计报告实际用到的语法子集：围栏代码块、标题、GFM 表格、有序 / 无序
    列表、引用、分割线与段落，外加行内代码 / 粗体 / 斜体。所有原始 HTML 在解析前
    即被 ``html.escape(..., quote=True)`` 转义，``<script>`` 只会以文本形式出现，
    代码块内部不再解析任何行内语法。
    """
    if not markdown_text:
        return ""
    escaped = html.escape(str(markdown_text), quote=True)
    return "\n".join(_render_blocks(escaped.split("\n")))


def _render_blocks(lines: list[str]) -> list[str]:
    """把已转义的行序列渲染成块级 HTML 列表。"""
    blocks: list[str] = []
    index = 0
    total = len(lines)
    while index < total:
        stripped = lines[index].strip()
        if not stripped:
            index += 1
            continue

        # 围栏代码块：内部不再解析任何行内语法
        if stripped.startswith("```"):
            index += 1
            code_lines: list[str] = []
            while index < total and not lines[index].strip().startswith("```"):
                code_lines.append(lines[index])
                index += 1
            index += 1  # 跳过收尾围栏（缺失时等价于吃到文末）
            blocks.append(
                '<pre class="md-code"><code>' + "\n".join(code_lines) + "</code></pre>"
            )
            continue

        heading = _HEADING_RE.match(stripped)
        if heading:
            tag, css_class = _HEADING_TAGS[len(heading.group(1))]
            text = _render_inline(heading.group(2).strip())
            blocks.append(f'<{tag} class="{css_class}">{text}</{tag}>')
            index += 1
            continue

        if _HR_RE.match(stripped):
            blocks.append('<hr class="md-hr" />')
            index += 1
            continue

        if _is_table_start(lines, index):
            table_html, index = _render_table(lines, index)
            blocks.append(table_html)
            continue

        if stripped.startswith("&gt;"):
            quoted: list[str] = []
            while index < total and lines[index].strip().startswith("&gt;"):
                quoted.append(lines[index].strip()[4:].lstrip())
                index += 1
            inner = "\n".join(_render_blocks(quoted))
            blocks.append(f'<blockquote class="md-quote">{inner}</blockquote>')
            continue

        if _UNORDERED_ITEM_RE.match(stripped):
            items: list[str] = []
            while index < total:
                match = _UNORDERED_ITEM_RE.match(lines[index].strip())
                if match is None:
                    break
                items.append(match.group(1).strip())
                index += 1
            body = "".join(f"<li>{_render_inline(item)}</li>" for item in items)
            blocks.append(f'<ul class="md-list">{body}</ul>')
            continue

        if _ORDERED_ITEM_RE.match(stripped):
            ordered: list[str] = []
            while index < total:
                match = _ORDERED_ITEM_RE.match(lines[index].strip())
                if match is None:
                    break
                ordered.append(match.group(1).strip())
                index += 1
            body = "".join(f"<li>{_render_inline(item)}</li>" for item in ordered)
            blocks.append(f'<ol class="md-list md-ol">{body}</ol>')
            continue

        # 段落：合并连续普通行（中日韩文本之间不插空格）
        paragraph: list[str] = [stripped]
        index += 1
        while index < total:
            candidate = lines[index].strip()
            if not candidate or _starts_block(lines, index):
                break
            paragraph.append(candidate)
            index += 1
        blocks.append(f'<p class="md-p">{_render_inline(_join_paragraph(paragraph))}</p>')
    return blocks


def _starts_block(lines: list[str], index: int) -> bool:
    """该行是否开启一个新块（供段落合并判断边界）。"""
    text = lines[index].strip()
    if not text or text.startswith("```") or text.startswith("&gt;"):
        return True
    if _HEADING_RE.match(text) or _HR_RE.match(text):
        return True
    if _UNORDERED_ITEM_RE.match(text) or _ORDERED_ITEM_RE.match(text):
        return True
    return _is_table_start(lines, index)


def _split_table_row(line: str) -> list[str]:
    row = line.strip()
    if row.startswith("|"):
        row = row[1:]
    if row.endswith("|"):
        row = row[:-1]
    return [cell.strip() for cell in row.split("|")]


def _is_table_separator(line: str) -> bool:
    if "|" not in line:
        return False
    cells = [cell for cell in _split_table_row(line) if cell]
    if not cells:
        return False
    return all(_TABLE_SEPARATOR_CELL_RE.match(cell) for cell in cells)


def _is_table_start(lines: list[str], index: int) -> bool:
    return (
        "|" in lines[index]
        and index + 1 < len(lines)
        and _is_table_separator(lines[index + 1])
    )


def _render_table(lines: list[str], index: int) -> tuple[str, int]:
    """渲染 GFM 管道表格，返回 ``(html, 下一行下标)``。"""
    headers = _split_table_row(lines[index])
    index += 2  # 跳过表头行与分隔行
    rows: list[list[str]] = []
    while index < len(lines) and lines[index].strip() and "|" in lines[index]:
        rows.append(_split_table_row(lines[index]))
        index += 1
    head_html = "".join(f"<th>{_render_inline(cell)}</th>" for cell in headers)
    body_html = "".join(
        "<tr>" + "".join(f"<td>{_render_inline(cell)}</td>" for cell in row) + "</tr>"
        for row in rows
    )
    table_html = (
        '<div class="md-table-wrap"><table class="md-table">'
        f"<thead><tr>{head_html}</tr></thead>"
        f"<tbody>{body_html}</tbody>"
        "</table></div>"
    )
    return table_html, index


def _render_inline(text: str) -> str:
    """行内语法：先占位行内代码，再处理粗体 / 斜体，最后回填空位。"""
    slots: list[str] = []

    def _stash(match: re.Match[str]) -> str:
        slots.append(match.group(1))
        return _INLINE_CODE_SLOT.format(len(slots) - 1)

    protected = _INLINE_CODE_RE.sub(_stash, text)
    protected = _BOLD_RE.sub(r"<strong>\1</strong>", protected)
    protected = _ITALIC_RE.sub(r"<em>\1</em>", protected)
    for position, code in enumerate(slots):
        protected = protected.replace(
            _INLINE_CODE_SLOT.format(position), f'<code class="inline">{code}</code>'
        )
    return protected


def _join_paragraph(parts: list[str]) -> str:
    """合并段落行：中日韩边界不插空格，其余按空格拼接。"""
    merged = parts[0]
    for part in parts[1:]:
        glue = "" if _CJK_RE.match(merged[-1:]) and _CJK_RE.match(part[:1]) else " "
        merged = f"{merged}{glue}{part}"
    return merged


class ReportService:
    """导出全量 / 批次 / 单事件的 Markdown 或 HTML 审计报告。"""

    def __init__(self, session) -> None:
        self._session = session
        self._alert_repo = AlertRepository(session)
        self._incident_repo = IncidentRepository(session)
        self._batch_repo = BatchRepository(session)
        self._remediation_repo = RemediationRepository(session)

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
            trim_blocks=True,
            lstrip_blocks=True,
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
            agent_remediations = self._remediation_repo.list_by_incident(incident.incident_id)
            incident_contexts.append(
                self._incident_context(
                    incident,
                    alerts,
                    evidence,
                    agent_remediations=agent_remediations,
                )
            )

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
            "batch_id_short": batch.batch_id[:12],
            "name": batch.name,
            "mode": batch.mode,
            "mode_label": _MODE_LABELS.get(batch.mode, batch.mode),
            "platform": batch.platform,
            "platform_label": _PLATFORM_LABELS.get(batch.platform, batch.platform),
            "status": batch.status,
            "status_label": _BATCH_STATUS_LABELS.get(batch.status, batch.status),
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
        *,
        agent_remediations: Sequence[IncidentRemediationORM] = (),
    ) -> dict[str, Any]:
        analysis_markdown = incident.analysis_markdown
        raw_stages = list(incident.stages_json or [])
        analysis_has_remediation = bool(
            analysis_markdown and ("处置" in analysis_markdown or "加固" in analysis_markdown)
        )
        return {
            "incident_id": incident.incident_id,
            "incident_id_short": incident.incident_id[:12],
            "title": incident.title,
            "risk_domain": incident.risk_domain,
            "risk_domain_label": _DOMAIN_LABELS.get(incident.risk_domain, incident.risk_domain),
            "severity": incident.severity,
            "severity_label": _SEVERITY_LABELS.get(incident.severity, incident.severity),
            "status": incident.status,
            "status_label": _STATUS_LABELS.get(incident.status, incident.status),
            "host": incident.host,
            "stages": [_STAGE_LABELS.get(str(st), str(st)) for st in raw_stages],
            "summary": incident.summary,
            "first_seen": _iso(incident.first_seen),
            "last_seen": _iso(incident.last_seen),
            "analysis_source": incident.analysis_source,
            "analysis_source_label": (
                _ANALYSIS_SOURCE_LABELS.get(incident.analysis_source, incident.analysis_source)
                if incident.analysis_source
                else "未研判"
            ),
            "analysis_markdown": (
                _shift_markdown_headings(analysis_markdown, offset=2)
                if analysis_markdown
                else None
            ),
            "analysis_has_remediation": analysis_has_remediation,
            "analysis_html": (
                render_markdown_to_html(analysis_markdown) if analysis_markdown else ""
            ),
            "alerts": [cls._alert_context(alert) for alert in alerts],
            "evidence": evidence,
            "remediations": cls._collect_remediations(alerts),
            "agent_remediations": [
                {
                    "remediation_id": row.remediation_id,
                    "agent_name": row.agent_name or "external-agent",
                    "priority": row.priority or "high",
                    "priority_label": _PRIORITY_LABELS.get(row.priority or "high", row.priority),
                    "priority_class": _PRIORITY_TAG_CLASS.get(row.priority or "high", "medium"),
                    "summary": row.summary or "",
                    "steps": list(row.steps_json or []),
                    "verification_steps": [str(v) for v in (row.verification_steps_json or [])],
                    "created_at": _iso(row.created_at),
                }
                for row in agent_remediations
            ],
        }

    @staticmethod
    def _alert_context(alert: AlertORM) -> dict[str, Any]:
        return {
            "alert_id": alert.alert_id,
            "alert_id_short": alert.alert_id[:12],
            "batch_id": alert.batch_id,
            "rule_id": alert.rule_id,
            "incident_id": alert.incident_id,
            "title": alert.title,
            "risk_domain": alert.risk_domain,
            "risk_domain_label": _DOMAIN_LABELS.get(alert.risk_domain, alert.risk_domain),
            "severity": alert.severity,
            "severity_label": _SEVERITY_LABELS.get(alert.severity, alert.severity),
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
            "alert_id_short": alert.alert_id[:12],
            "rule_id": alert.rule_id,
            "title": alert.title,
            "risk_domain": alert.risk_domain,
            "risk_domain_label": _DOMAIN_LABELS.get(alert.risk_domain, alert.risk_domain),
            "severity": alert.severity,
            "severity_label": _SEVERITY_LABELS.get(alert.severity, alert.severity),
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
        """汇总一条攻击链下全部告警的证据行（按 ``event_id`` 全局去重，按时间升序）。"""
        seen: set[str] = set()
        collected: list[tuple[NormalizedEventORM, str]] = []
        for alert in alerts:
            for event in self._alert_repo.get_evidence_events(alert.alert_id):
                if event.event_id in seen:
                    continue
                seen.add(event.event_id)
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


__all__ = [
    "BACKEND_DIR",
    "ReportService",
    "TEMPLATES_DIR",
    "VALID_FORMATS",
    "render_markdown_to_html",
]
