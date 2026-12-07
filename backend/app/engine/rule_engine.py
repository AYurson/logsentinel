"""规则引擎：声明式 YAML 规则 → 告警候选（``AlertCandidate``）。

三类检测语义
------------
``single``
    事件级匹配：命中即产出 1 条告警。
``threshold``
    基于**事件时间**的滑动窗口聚合：同一 ``group_by`` 键在 ``window_seconds``
    内累计到 ``threshold`` 条即触发。触发后清空窗口（推进窗口起点），并在
    ``cooldown_seconds`` 内抑制同一分组再次触发——既避免同一波攻击被拆成
    多份告警，也避免冷却期内反复爆炸。
``sequence``
    依赖前置规则的时序链：同一 ``group_by`` 键上，前置规则（``precondition_rule_id``）
    在 ``window_seconds`` 内已触发过，当前事件再命中本规则 ``match`` 时才产出告警
    （典型：SEC-001 爆破触发后 → SEC-002 登录成功）。

匹配条件全量支持
----------------
``source_type`` / ``action``（单值或列表）、``outcome``、``resource_target_glob``
（``fnmatch`` 任一）、``resource_target_regex``（``re.search`` 任一）、
``exclude_resource_target_regex``（任一命中即排除）、``exclude_actor_process``
（精确排除）、``metadata_regex``、``metadata_equals``（bool/str/int 精确匹配）、
``hour_range_utc``（``[start, end)`` 左闭右开，兼容跨午夜）。

时间确定性
----------
所有窗口计算只用事件自带 ``timestamp``，与系统墙钟无关；``evaluate_batch`` 先按
``(timestamp, 原始下标)`` 升序排序再逐条评估，保证同一批事件在任何运行形态下产出
完全一致的告警集合。
"""

from __future__ import annotations

import re
from collections import deque
from datetime import datetime, timedelta
from enum import Enum
from fnmatch import fnmatch
from typing import Any, Deque, Iterable, Mapping, Sequence
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from app.domain.models import NormalizedEvent
from app.engine.rule_loader import RuleDefinition, RuleMatchConfig

#: ``{{ placeholder }}`` 模板占位符（允许点号，如 ``{{ metadata.tty }}``）。
_TEMPLATE_RE = re.compile(r"\{\{\s*([A-Za-z0-9_.]+)\s*\}\}")

#: 窗口状态键：``(group_by 字段元组, 字段取值元组)``。
GroupKey = tuple[tuple[str, ...], tuple[Any, ...]]


def render_template(template: str, values: Mapping[str, Any]) -> str:
    """安全渲染 ``{{ key }}`` 模板：未知占位符替换为空串，``None`` 同样视为空。"""

    def _replace(match: re.Match[str]) -> str:
        value = values.get(match.group(1))
        return "" if value is None else str(value)

    return _TEMPLATE_RE.sub(_replace, template or "")


def _enum_value(value: Any) -> Any:
    """把 ``str`` 枚举解包为原始值；其他类型原样返回。"""
    return value.value if isinstance(value, Enum) else value


def _as_patterns(value: str | Sequence[str]) -> list[str]:
    if isinstance(value, str):
        return [value]
    return [str(item) for item in value]


def _safe_search(pattern: str, text: str) -> bool:
    """``re.search`` 的安全包装：非法正则视为不匹配，绝不打断整批评估。"""
    try:
        return re.search(pattern, text) is not None
    except re.error:
        return False


def _matches_any(spec: str | Sequence[str] | None, actual: Any) -> bool:
    """列表型条件内部为「或」：``spec`` 为 ``None`` 表示不限制。"""
    if spec is None:
        return True
    if isinstance(spec, str):
        return spec == actual
    return actual in spec


def _scalar_equals(expected: Any, actual: Any) -> bool:
    """标量相等判定；严格区分 ``bool`` 与 ``int``（``True == 1`` 不得混用）。"""
    if actual is None:
        return False
    if isinstance(expected, bool):
        if isinstance(actual, bool):
            return actual is expected
        return str(actual).strip().lower() == str(expected).lower()
    if isinstance(actual, bool):
        return False
    if expected == actual:
        return True
    return str(expected) == str(actual)


def _value_equals(expected: Any, actual: Any) -> bool:
    """``metadata_equals`` 的值比较：支持「期望值为列表则任一命中」。"""
    if isinstance(expected, (list, tuple, set)):
        return any(_scalar_equals(item, actual) for item in expected)
    return _scalar_equals(expected, actual)


def _actor_summary(event: NormalizedEvent) -> str:
    """组装告警的主体摘要（用户 / 进程 / PID / 来源 IP）。"""
    parts: list[str] = []
    if event.actor_user:
        parts.append(f"user:{event.actor_user}")
    if event.actor_process:
        parts.append(f"process:{event.actor_process}")
    if event.actor_pid is not None:
        parts.append(f"pid:{event.actor_pid}")
    if event.source_ip:
        parts.append(f"ip:{event.source_ip}")
    return " ".join(parts)


class AlertCandidate(BaseModel):
    """规则命中后的告警候选（尚未落库，``detail`` 承载描述与修复建议）。"""

    model_config = ConfigDict(extra="ignore")

    alert_id: str = Field(default_factory=lambda: f"alt_{uuid4().hex}")
    rule_id: str
    title: str
    risk_domain: str = "neutral"
    severity: str = "medium"
    stage: str | None = None
    host: str | None = None
    actor_summary: str = ""
    target_summary: str = ""
    first_seen: datetime
    last_seen: datetime
    event_ids: list[str] = Field(default_factory=list)
    detail: dict[str, Any] = Field(default_factory=dict)


class RuleEngine:
    """无状态化的规则评估器；窗口与触发记录保存在实例内（``reset()`` 可清空）。"""

    def __init__(self, rules: Iterable[RuleDefinition]) -> None:
        self._rules: list[RuleDefinition] = [rule for rule in rules if rule.enabled]
        #: ``rule_id → group_key → deque[(timestamp, event_id)]``（threshold 滑动窗口）
        self._window_state: dict[str, dict[GroupKey, Deque[tuple[datetime, str]]]] = {}
        #: ``rule_id → group_key → 最近触发时间``（cooldown 抑制与 sequence 前置判定）
        self._last_trigger: dict[str, dict[GroupKey, datetime]] = {}

    # ------------------------------------------------------------------ 公开 API

    @property
    def rules(self) -> list[RuleDefinition]:
        """当前参与评估的（已启用）规则。"""
        return list(self._rules)

    def reset(self) -> None:
        """清空全部窗口与触发状态（``evaluate_batch`` 开始时自动调用）。"""
        self._window_state.clear()
        self._last_trigger.clear()

    def evaluate_event(self, event: NormalizedEvent) -> list[AlertCandidate]:
        """流式评估单个事件（供实时回放器逐条调用）。"""
        candidates: list[AlertCandidate] = []
        for rule in self._rules:
            candidate: AlertCandidate | None = None
            if rule.type == "single":
                if self._matches(rule, event):
                    candidate = self._build_alert(rule, event, [event], count=1, window_seconds=None)
            elif rule.type == "threshold":
                candidate = self._evaluate_threshold(rule, event)
            elif rule.type == "sequence":
                candidate = self._evaluate_sequence(rule, event)
            # ``correlation`` 规则由 IncidentCorrelator 消费，不在事件级评估
            if candidate is not None:
                candidates.append(candidate)
        return candidates

    def evaluate_batch(self, events: Sequence[NormalizedEvent]) -> list[AlertCandidate]:
        """按事件时间升序评估整批事件，返回确定性有序的告警候选列表。"""
        self.reset()
        ordered = sorted(enumerate(events), key=lambda pair: (pair[1].timestamp, pair[0]))
        candidates: list[AlertCandidate] = []
        for _, event in ordered:
            candidates.extend(self.evaluate_event(event))
        return candidates

    # -------------------------------------------------------------- 匹配条件判定

    def _matches(self, rule: RuleDefinition, event: NormalizedEvent) -> bool:
        match = rule.match
        if match is None:
            # 无 match 条件的规则（理论上仅 correlation 使用）视为全匹配
            return True
        return (
            self._match_base(match, event)
            and self._match_target(match, event)
            and self._match_metadata(match, event)
            and self._match_hour_range(match, event)
        )

    @staticmethod
    def _match_base(match: RuleMatchConfig, event: NormalizedEvent) -> bool:
        if not _matches_any(match.source_type, _enum_value(event.source_type)):
            return False
        if not _matches_any(match.action, _enum_value(event.action)):
            return False
        if match.outcome is not None and match.outcome != _enum_value(event.outcome):
            return False
        if match.exclude_actor_process and event.actor_process in set(match.exclude_actor_process):
            return False
        return True

    @staticmethod
    def _match_target(match: RuleMatchConfig, event: NormalizedEvent) -> bool:
        target = event.resource_target or ""
        if match.resource_target_glob and not any(
            fnmatch(target, pattern) for pattern in match.resource_target_glob
        ):
            return False
        if match.resource_target_regex and not any(
            _safe_search(pattern, target) for pattern in match.resource_target_regex
        ):
            return False
        if match.exclude_resource_target_regex and any(
            _safe_search(pattern, target) for pattern in match.exclude_resource_target_regex
        ):
            return False
        return True

    @staticmethod
    def _match_metadata(match: RuleMatchConfig, event: NormalizedEvent) -> bool:
        if match.metadata_regex:
            for key, patterns in match.metadata_regex.items():
                actual = _metadata_value(event, key)
                if actual is None:
                    return False
                text = str(actual)
                if not any(_safe_search(pattern, text) for pattern in _as_patterns(patterns)):
                    return False
        if match.metadata_equals:
            for key, expected in match.metadata_equals.items():
                if not _value_equals(expected, _metadata_value(event, key)):
                    return False
        return True

    @staticmethod
    def _match_hour_range(match: RuleMatchConfig, event: NormalizedEvent) -> bool:
        if match.hour_range_utc is None:
            return True
        start, end = match.hour_range_utc
        hour = event.timestamp.hour  # 事件时间已归一化为 UTC
        if start == end:
            # 空区间语义歧义时按「不限制」处理，避免规则静默失效
            return True
        if start < end:
            return start <= hour < end
        # 跨午夜窗口，如 [22, 6) → hour >= 22 or hour < 6
        return hour >= start or hour < end

    # -------------------------------------------------------------- 分组与窗口状态

    @staticmethod
    def _field_value(event: NormalizedEvent, field: str) -> Any:
        if field.startswith("metadata."):
            return (event.metadata or {}).get(field.split(".", 1)[1])
        return _enum_value(getattr(event, field, None))

    @classmethod
    def _group_key(cls, fields: Sequence[str], event: NormalizedEvent) -> GroupKey:
        names = tuple(fields) or ("host",)
        return names, tuple(cls._field_value(event, name) for name in names)

    def _window_bucket(
        self, rule_id: str, group: GroupKey
    ) -> Deque[tuple[datetime, str]]:
        by_rule = self._window_state.setdefault(rule_id, {})
        return by_rule.setdefault(group, deque())

    def _triggered_at(self, rule_id: str, group: GroupKey) -> datetime | None:
        """查询某规则在某分组上的最近触发时间；分组字段不同则回退按字段集合匹配。"""
        fields, values = group
        by_rule = self._last_trigger.get(rule_id)
        if not by_rule:
            return None
        hit = by_rule.get((fields, values))
        if hit is not None:
            return hit
        return None

    def _lookup_trigger(self, rule_id: str, event: NormalizedEvent) -> datetime | None:
        """跨 ``group_by`` 差异的前置触发查找：优先本规则字段，其次任一已知字段集合。"""
        by_rule = self._last_trigger.get(rule_id)
        if not by_rule:
            return None
        for fields, values in by_rule:
            if tuple(self._field_value(event, name) for name in fields) == values:
                return by_rule[(fields, values)]
        return None

    def _mark_triggered(self, rule_id: str, group: GroupKey, at: datetime) -> None:
        self._last_trigger.setdefault(rule_id, {})[group] = at

    @staticmethod
    def _in_cooldown(last: datetime | None, at: datetime, cooldown_seconds: int) -> bool:
        if last is None or cooldown_seconds <= 0:
            return False
        return (at - last).total_seconds() < cooldown_seconds

    # -------------------------------------------------------------- 三类规则评估

    def _evaluate_threshold(
        self, rule: RuleDefinition, event: NormalizedEvent
    ) -> AlertCandidate | None:
        if not self._matches(rule, event):
            return None
        window_seconds = int(rule.window_seconds or 0)
        threshold = max(1, int(rule.threshold or 1))
        group = self._group_key(rule.group_by, event)
        bucket = self._window_bucket(rule.id, group)

        if window_seconds > 0:
            cutoff = event.timestamp - timedelta(seconds=window_seconds)
            while bucket and bucket[0][0] < cutoff:
                bucket.popleft()
        bucket.append((event.timestamp, event.event_id))

        if len(bucket) < threshold:
            return None
        if self._in_cooldown(
            self._triggered_at(rule.id, group), event.timestamp, int(rule.cooldown_seconds or 0)
        ):
            # 冷却期内只累积不放告警；窗口保留，冷却结束后可立即再次触发
            return None

        window_events = list(bucket)
        bucket.clear()  # 推进窗口起点，防止同一波攻击被重复计数成新告警
        self._mark_triggered(rule.id, group, event.timestamp)
        return self._build_alert(
            rule,
            event,
            window_events,
            count=len(window_events),
            window_seconds=window_seconds,
            extra={"group_by": list(group[0]), "group_key": list(group[1])},
        )

    def _evaluate_sequence(
        self, rule: RuleDefinition, event: NormalizedEvent
    ) -> AlertCandidate | None:
        precondition = rule.precondition_rule_id
        if not precondition:
            return None
        if not self._matches(rule, event):
            return None
        triggered_at = self._lookup_trigger(precondition, event)
        if triggered_at is None:
            return None

        window_seconds = int(rule.window_seconds or 0)
        if window_seconds > 0 and (event.timestamp - triggered_at).total_seconds() > window_seconds:
            return None

        group = self._group_key(rule.group_by, event)
        if self._in_cooldown(
            self._triggered_at(rule.id, group), event.timestamp, int(rule.cooldown_seconds or 0)
        ):
            return None

        self._mark_triggered(rule.id, group, event.timestamp)
        return self._build_alert(
            rule,
            event,
            [event],
            count=1,
            window_seconds=window_seconds,
            extra={
                "precondition_rule_id": precondition,
                "precondition_triggered_at": triggered_at.isoformat(),
                "group_by": list(group[0]),
                "group_key": list(group[1]),
            },
        )

    # -------------------------------------------------------------- 告警构造

    def _build_alert(
        self,
        rule: RuleDefinition,
        event: NormalizedEvent,
        window_events: Sequence[Any],
        *,
        count: int,
        window_seconds: int | None,
        extra: dict[str, Any] | None = None,
    ) -> AlertCandidate:
        first_seen, last_seen, event_ids = _window_bounds(window_events, event)
        values = self._template_values(event, rule=rule, count=count, window_seconds=window_seconds)
        detail: dict[str, Any] = {
            "rule_id": rule.id,
            "rule_name": rule.name,
            "rule_type": rule.type,
            "description": render_template(rule.description, values),
            "remediation": [render_template(item, values) for item in rule.remediation],
            "count": count,
            "window_seconds": window_seconds,
            "threshold": rule.threshold,
            "cooldown_seconds": rule.cooldown_seconds,
            "group_by": list(rule.group_by),
            "platform": _enum_value(event.platform),
            "source_type": _enum_value(event.source_type),
            "action": _enum_value(event.action),
            "outcome": _enum_value(event.outcome),
            "risk_domain": rule.risk_domain,
            "severity": rule.severity,
            "stage": rule.stage,
            "host": event.host,
            "source_ip": event.source_ip,
            "resource_type": _enum_value(event.resource_type),
            "resource_target": event.resource_target,
            "actor_user": event.actor_user,
            "actor_process": event.actor_process,
            "actor_pid": event.actor_pid,
            "match": rule.match.model_dump(exclude_none=True) if rule.match is not None else {},
            "event_metadata": dict(event.metadata or {}),
            "event_ids": event_ids,
        }
        if extra:
            detail.update(extra)
        return AlertCandidate(
            rule_id=rule.id,
            title=rule.name,
            risk_domain=rule.risk_domain,
            severity=rule.severity,
            stage=rule.stage,
            host=event.host,
            actor_summary=_actor_summary(event),
            target_summary=(event.resource_target or _enum_value(event.resource_type) or "")[:512],
            first_seen=first_seen,
            last_seen=last_seen,
            event_ids=event_ids,
            detail=detail,
        )

    @staticmethod
    def _template_values(
        event: NormalizedEvent,
        *,
        rule: RuleDefinition,
        count: int,
        window_seconds: int | None,
    ) -> dict[str, Any]:
        metadata = dict(event.metadata or {})
        values: dict[str, Any] = {
            "rule_id": rule.id,
            "rule_name": rule.name,
            "stage": rule.stage or "",
            "host": event.host or "",
            "platform": _enum_value(event.platform),
            "source_type": _enum_value(event.source_type),
            "source_ip": event.source_ip or "",
            "actor_user": event.actor_user or "",
            "actor_process": event.actor_process or "",
            "actor_pid": "" if event.actor_pid is None else event.actor_pid,
            "action": _enum_value(event.action),
            "outcome": _enum_value(event.outcome),
            "resource_type": _enum_value(event.resource_type),
            "resource_target": event.resource_target or "",
            "risk_domain": _enum_value(event.risk_domain),
            "timestamp": event.timestamp.isoformat(),
            "count": count,
            "window_seconds": "" if window_seconds is None else window_seconds,
            "threshold": "" if rule.threshold is None else rule.threshold,
            "cooldown_seconds": rule.cooldown_seconds,
            "description": rule.description,
        }
        for key, value in metadata.items():
            # metadata 字段以原名与 ``metadata.<key>`` 双名下暴露，且不覆盖顶层语义
            values.setdefault(key, value)
            values[f"metadata.{key}"] = value
        return values


def _window_bounds(
    window_events: Sequence[Any], fallback_event: NormalizedEvent
) -> tuple[datetime, datetime, list[str]]:
    """从窗口条目（事件对象或 ``(timestamp, event_id)`` 元组）提取时间边界与事件 ID。"""
    if not window_events:
        return fallback_event.timestamp, fallback_event.timestamp, [fallback_event.event_id]
    first = window_events[0]
    if isinstance(first, tuple):
        first_seen = first[0]
        last_seen = window_events[-1][0]
        event_ids = [event_id for _, event_id in window_events]
    else:
        first_seen = first.timestamp
        last_seen = window_events[-1].timestamp
        event_ids = [item.event_id for item in window_events]
    return first_seen, last_seen, event_ids


def _metadata_value(event: NormalizedEvent, key: str) -> Any:
    """取规则匹配用的字段值：先查 ``metadata``，再回退到事件顶层字段。"""
    metadata = event.metadata or {}
    if key in metadata:
        return metadata[key]
    if key.startswith("metadata."):
        return metadata.get(key.split(".", 1)[1])
    return _enum_value(getattr(event, key, None))


__all__ = [
    "AlertCandidate",
    "RuleEngine",
    "render_template",
]
