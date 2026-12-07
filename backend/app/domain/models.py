"""核心领域模型：统一归一化事件（``NormalizedEvent``）与平台无关的行为语义枚举。

对齐 ``docs/architecture.md`` 3.1 节：无论 Linux ``auth.log`` / ``syslog`` / ``auditd``
还是二期 Android ``logcat``，解析后都归一化为同一结构，使规则引擎、关联引擎、
关系图谱与前端检索完全平台无关（开闭原则）。
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator


def utcnow() -> datetime:
    """返回带时区的当前 UTC 时间（替代已废弃的 ``datetime.utcnow()``）。"""
    return datetime.now(timezone.utc)


class Platform(str, Enum):
    """事件来源平台。"""

    linux = "linux"
    android = "android"


class SourceType(str, Enum):
    """日志源类型 / 解析器标识。"""

    auth = "auth"
    syslog = "syslog"
    auditd = "auditd"
    logcat = "logcat"


class ActionType(str, Enum):
    """标准化行为动词：主体（Actor）对目标资源（Resource）做了什么。"""

    auth_failed = "auth_failed"
    auth_success = "auth_success"
    privilege_escalation = "privilege_escalation"
    account_change = "account_change"
    process_exec = "process_exec"
    service_anomaly = "service_anomaly"
    file_read = "file_read"
    file_write = "file_write"
    device_access = "device_access"
    # 二期 Android 扩展动词
    permission_use = "permission_use"
    clipboard_read = "clipboard_read"
    background_data_access = "background_data_access"
    system_event = "system_event"


class ResourceType(str, Enum):
    """被操作资源分类。"""

    host = "host"
    account = "account"
    file = "file"
    device = "device"
    process = "process"
    network = "network"
    permission = "permission"


class OutcomeType(str, Enum):
    """行为结果。"""

    success = "success"
    failure = "failure"
    unknown = "unknown"


class RiskDomain(str, Enum):
    """风险域：安全威胁 / 隐私侵犯 / 中性基线。"""

    security = "security"
    privacy = "privacy"
    neutral = "neutral"


class Severity(str, Enum):
    """严重级别。"""

    info = "info"
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class IncidentStatus(str, Enum):
    """事件处置状态。"""

    open = "open"
    investigating = "investigating"
    confirmed = "confirmed"
    false_positive = "false_positive"
    resolved = "resolved"


class NormalizedEvent(BaseModel):
    """跨平台统一归一化事件。

    时间字段一律使用 timezone-aware UTC ``datetime``；传入无时区时间时按 UTC 解释，
    传入其他时区时统一换算为 UTC，保证「事件时间确定性」聚合口径一致。
    """

    model_config = ConfigDict(extra="ignore", str_strip_whitespace=False)

    event_id: str = Field(default_factory=lambda: f"evt_{uuid4().hex}")
    batch_id: str
    timestamp: datetime
    platform: Platform = Platform.linux
    source_type: SourceType
    host: str
    actor_user: str | None = None
    actor_process: str | None = None
    actor_pid: int | None = None
    source_ip: str | None = None
    action: ActionType
    resource_type: ResourceType
    resource_target: str | None = None
    outcome: OutcomeType = OutcomeType.unknown
    risk_domain: RiskDomain = RiskDomain.neutral
    severity_hint: Severity | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    raw_log: str = ""
    line_number: int = 0

    @field_validator("timestamp")
    @classmethod
    def _normalize_timestamp_to_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)


__all__ = [
    "ActionType",
    "IncidentStatus",
    "NormalizedEvent",
    "OutcomeType",
    "Platform",
    "ResourceType",
    "RiskDomain",
    "Severity",
    "SourceType",
    "utcnow",
]
