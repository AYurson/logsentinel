"""跨日志关联引擎：多条告警 → 攻击链事件（``IncidentCandidate``）。

关联语义
--------
对每条 ``type: correlation`` 规则：

1. 取该规则 ``sequence_rules`` 声明过的阶段与规则 ID 白名单，过滤出相关告警；
2. 按 ``group_by_entity``（如 ``["host"]``）分组，组内按告警 ``first_seen`` 升序；
3. 以**事件时间**为准做滑动窗口切簇：从每个起点向后扩展，直到下一条告警超出
   ``window_seconds``，得到该起点对应的最大时间簇；
4. 簇内命中的**不同阶段数** ≥ ``min_stages_matched`` 时生成 1 条 Incident，并收集
   簇内全部命中阶段的告警 ID；生成后窗口直接推进到簇尾，保证同一实体时间簇只产出
   1 条 Incident（例如 CORR-001 命中 3 阶段、CORR-002 仅命中 1 阶段时，只有
   CORR-001 产出 1 条 Incident，不产生冗余重复）；
5. 阶段数不足时起点后移一位继续扫描，避免「前段噪音簇」吞掉后续有效链路。

所有时间计算只使用告警自身的事件时间（``first_seen`` / ``last_seen``），与系统墙钟
无关，从而保证离线批量上传与实时回放产出完全一致的攻击链。
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime
from typing import Any, Iterable, Sequence
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from app.engine.rule_engine import AlertCandidate, _enum_value, render_template
from app.engine.rule_loader import RuleDefinition


class IncidentCandidate(BaseModel):
    """关联命中后的攻击链候选（尚未落库）。"""

    model_config = ConfigDict(extra="ignore")

    incident_id: str = Field(default_factory=lambda: f"inc_{uuid4().hex}")
    rule_id: str
    title: str
    risk_domain: str = "neutral"
    severity: str = "medium"
    host: str | None = None
    stages: list[str] = Field(default_factory=list)
    summary: str = ""
    first_seen: datetime
    last_seen: datetime
    alert_ids: list[str] = Field(default_factory=list)


class IncidentCorrelator:
    """把告警流按声明的攻击阶段聚合成攻击链事件。"""

    def __init__(self, correlation_rules: Iterable[RuleDefinition]) -> None:
        self._rules: list[RuleDefinition] = [
            rule
            for rule in correlation_rules
            if rule.enabled and rule.type == "correlation" and rule.sequence_rules
        ]

    @property
    def rules(self) -> list[RuleDefinition]:
        """当前参与关联的（已启用）关联规则。"""
        return list(self._rules)

    def correlate(self, alerts: Sequence[AlertCandidate]) -> list[IncidentCandidate]:
        """对给定告警列表做跨规则关联，返回有序的 Incident 候选列表。"""
        incidents: list[IncidentCandidate] = []
        if not alerts:
            return incidents
        for rule in self._rules:
            incidents.extend(self._correlate_rule(rule, alerts))
        return incidents

    # ------------------------------------------------------------------ 内部实现

    def _correlate_rule(
        self, rule: RuleDefinition, alerts: Sequence[AlertCandidate]
    ) -> list[IncidentCandidate]:
        rule_id_to_stage = self._rule_id_to_stage(rule)
        if not rule_id_to_stage:
            return []

        relevant = [alert for alert in alerts if alert.rule_id in rule_id_to_stage]
        if not relevant:
            return []

        group_fields = list(rule.group_by_entity) or ["host"]
        buckets: dict[tuple[Any, ...], list[AlertCandidate]] = defaultdict(list)
        for alert in relevant:
            buckets[_entity_key(alert, group_fields)].append(alert)

        window_seconds = int(rule.window_seconds or 0)
        min_stages = max(1, int(rule.min_stages_matched or 1))
        incidents: list[IncidentCandidate] = []
        for entity_key, group in buckets.items():
            ordered = sorted(group, key=lambda item: (item.first_seen, item.alert_id))
            incidents.extend(
                self._scan_entity(
                    rule,
                    group_fields,
                    entity_key,
                    ordered,
                    window_seconds=window_seconds,
                    min_stages=min_stages,
                )
            )
        return incidents

    def _scan_entity(
        self,
        rule: RuleDefinition,
        group_fields: Sequence[str],
        entity_key: tuple[Any, ...],
        ordered: Sequence[AlertCandidate],
        *,
        window_seconds: int,
        min_stages: int,
    ) -> list[IncidentCandidate]:
        """在单个实体的告警时间线上滑动切簇，每个有效簇产出 1 条 Incident。"""
        stage_by_rule = self._rule_id_to_stage(rule)
        total = len(ordered)
        incidents: list[IncidentCandidate] = []
        start = 0
        while start < total:
            end = start
            while (
                end < total
                and (ordered[end].first_seen - ordered[start].first_seen).total_seconds()
                <= window_seconds
            ):
                end += 1
            cluster = ordered[start:end]
            matched = [
                stage.stage_name
                for stage in rule.sequence_rules
                if any(alert.rule_id in stage.rule_ids for alert in cluster)
            ]
            if len(matched) >= min_stages:
                incidents.append(
                    self._build_incident(
                        rule,
                        group_fields,
                        entity_key,
                        cluster,
                        matched,
                        window_seconds=window_seconds,
                        min_stages=min_stages,
                        stage_by_rule=stage_by_rule,
                    )
                )
                start = end  # 簇尾推进：同一时间簇不重复产出 Incident
            else:
                start += 1  # 阶段不足：后移起点，继续寻找有效链路
        return incidents

    def _build_incident(
        self,
        rule: RuleDefinition,
        group_fields: Sequence[str],
        entity_key: tuple[Any, ...],
        cluster: Sequence[AlertCandidate],
        matched_stages: Sequence[str],
        *,
        window_seconds: int,
        min_stages: int,
        stage_by_rule: dict[str, str],
    ) -> IncidentCandidate:
        first_seen = min(alert.first_seen for alert in cluster)
        last_seen = max(alert.last_seen for alert in cluster)
        host = _entity_host(group_fields, entity_key, cluster)
        link_values = _link_values(rule, cluster)

        values: dict[str, Any] = {
            "rule_id": rule.id,
            "rule_name": rule.name,
            "host": host or "",
            "stage_count": len(matched_stages),
            "alert_count": len(cluster),
            "window_seconds": window_seconds,
            "min_stages_matched": min_stages,
            "stages": " / ".join(matched_stages),
            "event_time": first_seen.isoformat(),
            "link_values": link_values,
        }
        for key, value in link_values.items():
            values.setdefault(f"link_{key}", value)

        summary = render_template(rule.summary_template or rule.description, values).strip()
        if not summary:
            summary = f"主机 {host or '未知'} 命中 {len(matched_stages)} 个攻击阶段、{len(cluster)} 条告警。"

        return IncidentCandidate(
            rule_id=rule.id,
            title=rule.name,
            risk_domain=rule.risk_domain,
            severity=rule.severity,
            host=host,
            stages=list(matched_stages),
            summary=summary,
            first_seen=first_seen,
            last_seen=last_seen,
            alert_ids=[alert.alert_id for alert in cluster],
        )

    @staticmethod
    def _rule_id_to_stage(rule: RuleDefinition) -> dict[str, str]:
        """``规则 ID → 阶段名`` 映射（同一规则归属多阶段时取声明靠前者）。"""
        mapping: dict[str, str] = {}
        for stage in rule.sequence_rules:
            for rule_id in stage.rule_ids:
                mapping.setdefault(rule_id, stage.stage_name)
        return mapping


def _entity_key(alert: AlertCandidate, fields: Sequence[str]) -> tuple[Any, ...]:
    return tuple(_enum_value(getattr(alert, field, None)) for field in fields)


def _entity_host(
    fields: Sequence[str],
    entity_key: tuple[Any, ...],
    cluster: Sequence[AlertCandidate],
) -> str | None:
    if "host" in fields:
        value = entity_key[list(fields).index("host")]
        if value:
            return str(value)
    for alert in cluster:
        if alert.host:
            return alert.host
    return None


def _link_values(rule: RuleDefinition, cluster: Sequence[AlertCandidate]) -> dict[str, Any]:
    """从告警明细中提取 ``link_keys`` 对应实体的去重取值（用于串联证据链）。"""
    keys = [key for key in rule.link_keys if key]
    if not keys:
        return {}
    collected: dict[str, list[str]] = defaultdict(list)
    for alert in cluster:
        for key in keys:
            value = alert.detail.get(key)
            if value in (None, ""):
                continue
            text = str(value)
            if text not in collected[key]:
                collected[key].append(text)
    # 单值直接给出字符串，多值用 " / " 连接，便于 summary 模板直接引用
    return {key: " / ".join(values) for key, values in collected.items()}


__all__ = ["IncidentCandidate", "IncidentCorrelator"]
