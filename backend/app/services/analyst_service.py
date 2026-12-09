"""研判服务：策略模式实现「OpenAI 兼容接口 + 离线模板」双通道，失败自动降级。

对齐 ``frontend/src/types/api.ts`` 的 ``IncidentAnalysis``：
``{incident_id, analysis_source, markdown, model, degraded_reason, generated_at}``，
其中 ``analysis_source`` 取值 ``openai_compatible`` / ``template_fallback``。

* ``OpenAICompatibleAnalyst``：``httpx.Client`` 调用 ``{base_url}/chat/completions``，
  Bearer 鉴权、``timeout=settings.llm_timeout``，解析 ``choices[0].message.content``；
  超时 / 网络错误 / 非 200 / 空响应统一抛 ``AnalystError``，由服务降级。
* ``TemplateAnalyst``：离线确定性生成四段结构化中文 Markdown，融合 Incident 阶段、
  告警标题/时间/目标、至多 10 条证据 ``raw_log`` 与规则 ``remediation``。
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Sequence

import httpx

from app.core.config import Settings
from app.domain.models import utcnow
from app.repositories.alert_repo import AlertRepository
from app.repositories.incident_repo import IncidentRepository
from app.repositories.orm_models import AlertORM, IncidentORM, NormalizedEventORM
from app.services.llm_config_service import get_effective_llm_settings

#: 攻击阶段中文名（未知阶段回退原值）。
STAGE_LABELS: dict[str, str] = {
    "initial_access": "初始访问",
    "privilege_escalation": "权限提升",
    "execution": "执行",
    "persistence": "持久化",
    "privacy_collection": "隐私采集",
    "exfiltration": "数据外泄",
}

RISK_DOMAIN_LABELS: dict[str, str] = {
    "security": "安全威胁",
    "privacy": "隐私侵犯",
    "neutral": "中性基线",
}

SEVERITY_LABELS: dict[str, str] = {
    "info": "信息",
    "low": "低危",
    "medium": "中危",
    "high": "高危",
    "critical": "严重",
}

#: 证据原文在模板中最多展示条数。
MAX_EVIDENCE_LINES = 10


class AnalystError(RuntimeError):
    """LLM 研判失败（超时 / 网络 / 非 200 / 空响应 / 结构不符），触发降级。"""


@dataclass
class AnalystResult:
    """一次研判的产物。"""

    markdown: str
    model: str | None = None
    degraded_reason: str | None = None


def _iso(value: datetime | None) -> str:
    return value.isoformat() if isinstance(value, datetime) else ("" if value is None else str(value))


def _stage_label(stage: str | None) -> str:
    if not stage:
        return "未标注"
    return STAGE_LABELS.get(stage, stage)


class BaseAnalyst(ABC):
    """研判策略抽象：把 Incident + 告警 + 证据转成判定结果。"""

    @abstractmethod
    def analyze(
        self,
        incident: IncidentORM,
        alerts: Sequence[AlertORM],
        evidence: Sequence[NormalizedEventORM],
    ) -> AnalystResult:
        """生成研判结果（Markdown + 模型标识 + 降级原因）。"""


class OpenAICompatibleAnalyst(BaseAnalyst):
    """OpenAI 兼容 ``/chat/completions`` 接口研判策略。"""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings

    def analyze(
        self,
        incident: IncidentORM,
        alerts: Sequence[AlertORM],
        evidence: Sequence[NormalizedEventORM],
    ) -> AnalystResult:
        url = f"{self._settings.llm_base_url.rstrip('/')}/chat/completions"
        payload = {
            "model": self._settings.llm_model,
            "temperature": 0.2,
            "messages": self._build_messages(incident, alerts, evidence),
        }
        api_key = self._settings.llm_api_key.strip()
        headers = {"Content-Type": "application/json"}
        if api_key:  # 本地 Ollama 等免鉴权端点不发送空的 "Bearer "
            headers["Authorization"] = f"Bearer {api_key}"
        try:
            with httpx.Client(timeout=self._settings.effective_llm_timeout) as client:
                response = client.post(url, json=payload, headers=headers)
        except httpx.HTTPError as exc:  # TimeoutException / TransportError / ...
            raise AnalystError(f"网络异常：{exc}") from exc

        if response.status_code != 200:
            raise AnalystError(f"接口返回非 200：{response.status_code}")
        try:
            content = response.json()["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError, ValueError) as exc:
            raise AnalystError("响应结构不符合 chat/completions 契约") from exc
        if not isinstance(content, str) or not content.strip():
            raise AnalystError("接口返回空内容")
        return AnalystResult(markdown=content.strip(), model=self._settings.llm_model)

    @staticmethod
    def _build_messages(
        incident: IncidentORM,
        alerts: Sequence[AlertORM],
        evidence: Sequence[NormalizedEventORM],
    ) -> list[dict[str, str]]:
        stage_text = " / ".join(_stage_label(stage) for stage in (incident.stages_json or [])) or "未标注"
        alert_lines = [
            f"- [{_stage_label(a.stage)}] {a.title} | 时间 {_iso(a.first_seen)} | 目标 {a.target_summary or '-'}"
            for a in alerts
        ]
        evidence_lines = [
            f"- {ev.source_type} L{ev.line_number}: {ev.raw_log.strip()[:200]}"
            for ev in list(evidence)[:MAX_EVIDENCE_LINES]
        ]
        user_content = (
            f"事件标题：{incident.title}\n"
            f"风险域：{RISK_DOMAIN_LABELS.get(incident.risk_domain, incident.risk_domain)}\n"
            f"威胁等级：{SEVERITY_LABELS.get(incident.severity, incident.severity)}\n"
            f"主机：{incident.host or '未知'}\n"
            f"覆盖阶段：{stage_text}\n"
            f"摘要：{incident.summary}\n\n"
            f"关联告警：\n" + ("\n".join(alert_lines) or "无") + "\n\n"
            f"关键证据：\n" + ("\n".join(evidence_lines) or "无")
        )
        system = (
            "你是资深主机安全与隐私合规分析师。请基于提供的事件与证据，输出四段结构化中文 Markdown，"
            "标题必须依次为：## 1. 事件定性与威胁等级、## 2. 攻击与隐私侵犯链路复盘、"
            "## 3. 潜在影响评估、## 4. 分层处置与加固建议。"
        )
        return [
            {"role": "system", "content": system},
            {"role": "user", "content": user_content},
        ]


class TemplateAnalyst(BaseAnalyst):
    """离线确定性模板研判策略（无 LLM 依赖，四段结构化中文 Markdown）。"""

    def analyze(
        self,
        incident: IncidentORM,
        alerts: Sequence[AlertORM],
        evidence: Sequence[NormalizedEventORM],
    ) -> AnalystResult:
        return AnalystResult(markdown=self._render(incident, alerts, evidence), model=None)

    def _render(
        self,
        incident: IncidentORM,
        alerts: Sequence[AlertORM],
        evidence: Sequence[NormalizedEventORM],
    ) -> str:
        stages = list(incident.stages_json or [])
        stage_text = " / ".join(_stage_label(stage) for stage in stages) or "未标注"
        risk_label = RISK_DOMAIN_LABELS.get(incident.risk_domain, incident.risk_domain)
        severity_label = SEVERITY_LABELS.get(incident.severity, incident.severity)
        remediations = _collect_remediations(alerts)

        lines: list[str] = []

        # 1. 事件定性与威胁等级
        lines.append("## 1. 事件定性与威胁等级")
        lines.append("")
        lines.append(f"- **事件标题**：{incident.title}")
        lines.append(f"- **风险域**：{risk_label}")
        lines.append(f"- **威胁等级**：{severity_label}")
        lines.append(f"- **处置状态**：{incident.status}")
        lines.append(f"- **影响主机**：{incident.host or '未知'}")
        lines.append(f"- **时间范围**：{_iso(incident.first_seen)} ~ {_iso(incident.last_seen)}")
        lines.append(f"- **覆盖阶段**：{stage_text}")
        lines.append("")
        lines.append(incident.summary.strip() or "（无摘要）")
        lines.append("")

        # 2. 攻击与隐私侵犯链路复盘
        lines.append("## 2. 攻击与隐私侵犯链路复盘")
        lines.append("")
        if alerts:
            lines.append("| 阶段 | 告警 | 首次出现 | 最后出现 | 目标 |")
            lines.append("| --- | --- | --- | --- | --- |")
            for alert in alerts:
                lines.append(
                    f"| {_stage_label(alert.stage)} | {alert.title} | "
                    f"{_iso(alert.first_seen)} | {_iso(alert.last_seen)} | "
                    f"{alert.target_summary or '-'} |"
                )
            lines.append("")
            lines.append("关键证据（原始日志）：")
            lines.append("")
            for event in list(evidence)[:MAX_EVIDENCE_LINES]:
                snippet = (event.raw_log or "").strip().replace("\n", " ")
                lines.append(f"- `{event.source_type}` L{event.line_number}：{snippet[:200]}")
            if not evidence:
                lines.append("- 暂无可回溯的证据行。")
        else:
            lines.append("该事件未关联任何告警。")
        lines.append("")

        # 3. 潜在影响评估
        lines.append("## 3. 潜在影响评估")
        lines.append("")
        if "privacy" in stages or incident.risk_domain == "privacy":
            lines.append(
                "- 本次事件涉及隐私侵犯行为，攻击者可能已获取凭证、私有文档或音视频采集权限，"
                "存在数据外泄与合规处罚风险。"
            )
        if "initial_access" in stages or "privilege_escalation" in stages:
            lines.append(
                "- 攻击者已突破边界并完成权限提升，主机 root 能力可能被滥用，需按已失陷资产处置。"
            )
        if "persistence" in stages:
            lines.append("- 已观察到持久化迹象（如伪装守护进程），清理不彻底将导致反复回连。")
        if not lines[-1].startswith("-"):
            lines.append("- 依据关联告警与证据评估，本次事件对主机与数据资产的直接影响需结合业务上下文确认。")
        lines.append("")

        # 4. 分层处置与加固建议
        lines.append("## 4. 分层处置与加固建议")
        lines.append("")
        lines.append("**立即处置（止血）：**")
        lines.append(f"- 隔离主机 **{incident.host or '未知'}**，阻断可疑来源 IP 的 SSH 访问，保留现场证据。")
        if "privilege_escalation" in stages:
            lines.append("- 回收异常会话与 sudo 授权，重置受影响账号口令与密钥。")
        if "persistence" in stages:
            lines.append("- 排查并清除异常 cron / systemd 单元与伪装进程，重启前先确认无残留自启项。")
        lines.append("")
        lines.append("**加固建议：**")
        if remediations:
            for index, item in enumerate(remediations, start=1):
                lines.append(f"{index}. {item}")
        else:
            lines.append(
                "1. 复核该主机的认证日志、审计日志与敏感资源访问记录，并按最小权限原则收紧访问控制。"
            )
        lines.append("")
        return "\n".join(lines)


def _collect_remediations(alerts: Sequence[AlertORM]) -> list[str]:
    """从告警 ``detail_json.remediation`` 收集去重后的修复建议（保序）。"""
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


class AnalystService:
    """研判编排服务：优先 LLM，失败无缝降级模板，并落库研判结果。"""

    def __init__(self, session, settings: Settings | None = None) -> None:
        self._session = session
        self._settings = settings or get_effective_llm_settings(session)
        self._incident_repo = IncidentRepository(session)
        self._alert_repo = AlertRepository(session)

    def analyze_incident(self, incident_id: str) -> dict[str, Any]:
        """对指定攻击链生成研判并持久化。

        Raises:
            LookupError: 攻击链不存在。
        """
        incident = self._incident_repo.get(incident_id)
        if incident is None:
            raise LookupError(f"攻击链不存在: {incident_id!r}")

        alerts = self._alert_repo.list_by_incident(incident_id)
        evidence = self._collect_evidence(alerts)

        source = "template_fallback"
        degraded_reason: str | None = None
        result: AnalystResult | None = None

        if self._settings.llm_enabled:
            try:
                result = OpenAICompatibleAnalyst(self._settings).analyze(incident, alerts, evidence)
                source = "openai_compatible"
            except Exception as exc:  # noqa: BLE001 - 任何 LLM 失败都必须无缝降级
                raw_reason = f"{type(exc).__name__}: {exc}"
                secret = (self._settings.llm_api_key or "").strip()
                if secret and secret in raw_reason:
                    raw_reason = raw_reason.replace(secret, "***")
                degraded_reason = raw_reason
                result = None

        if result is None:
            result = TemplateAnalyst().analyze(incident, alerts, evidence)
            source = "template_fallback"
            if degraded_reason is None:
                degraded_reason = "未配置 LLM 凭据，使用离线模板研判"

        self._incident_repo.save_analysis(incident_id, source, result.markdown)
        self._session.commit()

        return {
            "incident_id": incident_id,
            "analysis_source": source,
            "markdown": result.markdown,
            "model": result.model,
            "degraded_reason": degraded_reason,
            "generated_at": utcnow().isoformat(),
        }

    def _collect_evidence(self, alerts: Sequence[AlertORM]) -> list[NormalizedEventORM]:
        """回溯告警证据事件，按事件 ID 去重并按时间升序。"""
        seen: set[str] = set()
        events: list[NormalizedEventORM] = []
        for alert in alerts:
            for event in self._alert_repo.get_evidence_events(alert.alert_id):
                if event.event_id in seen:
                    continue
                seen.add(event.event_id)
                events.append(event)
        events.sort(key=lambda item: (item.timestamp, item.event_id))
        return events


__all__ = [
    "AnalystError",
    "AnalystResult",
    "AnalystService",
    "BaseAnalyst",
    "OpenAICompatibleAnalyst",
    "TemplateAnalyst",
]
