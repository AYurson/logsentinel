"""``logcat`` 解析器：Android 权限使用（``AppOps`` / ``PermissionManager``）与系统事件。

``TAG`` 在真实 logcat 中可能带尾随空格（``AppOps :``、``Zygote  :``），故头部正则用
``(?P<tag>.*?)\\s*:\\s`` 段；只有 ``AppOps`` / ``PermissionManager`` 且命中敏感权限的行
才产出 ``permission_use``，其余标签与权限统一降级为中性 ``system_event``。
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, ClassVar, Final

from app.domain.models import (
    ActionType,
    NormalizedEvent,
    OutcomeType,
    Platform,
    ResourceType,
    RiskDomain,
    SourceType,
)
from app.parsers.base import BaseLogParser, ParseContext, clamp_confidence

#: ``12-01 03:05:11.120  1234  1300 I AppOps  : startOperation: ...``
_LOGCAT_RE = re.compile(
    r"^(?P<month>\d{2})-(?P<day>\d{2})\s+(?P<time>\d{2}:\d{2}:\d{2})\.(?P<millis>\d{3,6})\s+"
    r"(?P<pid>\d+)\s+(?P<tid>\d+)\s+(?P<level>[VDIWEFA])\s+(?P<tag>.*?)\s*:\s?(?P<message>.*)$"
)
#: Android 应用管道分隔日志：``20171223-22:15:29:606|Step_LSC|30002312|onStandStepChanged 3579``
_PIPE_APP_LOG_RE = re.compile(
    r"^(?P<year>\d{4})(?P<month>\d{2})(?P<day>\d{2})-"
    r"(?P<time>\d{2}:\d{2}:\d{2}):(?P<millis>\d{1,6})\|"
    r"(?P<tag>[^|]+)\|(?P<pid>\d+)\|(?P<message>.*)$"
)
#: ``--------- beginning of main``
_BEGINNING_RE = re.compile(r"^-{2,}\s*beginning of\b")
#: 无头部（仅 ``TAG: message`` 片段）时的兜底形状，仅对已知标签生效，避免把杂行当事件。
_FRAGMENT_RE = re.compile(r"^(?P<tag>[A-Za-z][\w.$-]{0,40}?)\s*:\s?(?P<message>.*)$")
_FRAGMENT_TAGS: Final[frozenset[str]] = frozenset(
    {"AppOps", "PermissionManager", "Telecom", "WifiService"}
)

_PERMISSION_TAGS: Final[frozenset[str]] = frozenset({"AppOps", "PermissionManager"})
_SENSITIVE_PERMISSIONS: Final[tuple[str, ...]] = (
    "CAMERA",
    "READ_CONTACTS",
    "ACCESS_FINE_LOCATION",
    "RECORD_AUDIO",
    "READ_SMS",
)

_PERMISSION_FIELD_RE = re.compile(r"\bpermission=(?P<permission>[A-Za-z0-9_.]+)")
_PACKAGE_RE = re.compile(r"\bpackage=(?P<package>[A-Za-z0-9_.]+)")
_UID_RE = re.compile(r"\buid=(?P<uid>\d+)")
_OP_RE = re.compile(r"\bop=(?P<op>[A-Za-z0-9_]+)")


class AndroidLogcatParser(BaseLogParser):
    """Android ``logcat`` 解析器（``source_type=logcat``）。"""

    platform: ClassVar[Platform] = Platform.android
    source_type: ClassVar[SourceType] = SourceType.logcat

    def can_parse(self, sample_lines: list[str]) -> float:
        lines = self._sample_lines(sample_lines)
        if not lines:
            return 0.0
        matches = sum(
            1
            for line in lines
            if _LOGCAT_RE.match(line.strip()) or _PIPE_APP_LOG_RE.match(line.strip())
        )
        markers = sum(1 for line in lines if _BEGINNING_RE.match(line.strip()))
        if matches == 0 and markers == 0:
            return 0.0
        return clamp_confidence(0.35 + 0.6 * (matches / len(lines)) + (0.05 if markers else 0.0))

    def parse_lines(self, lines: list[str], context: ParseContext) -> list[NormalizedEvent]:
        events: list[NormalizedEvent] = []
        for line_number, raw in enumerate(lines, start=1):
            line = raw.rstrip("\n")
            stripped = line.strip()
            if not stripped or _BEGINNING_RE.match(stripped) is not None:
                continue

            match = _LOGCAT_RE.match(stripped)
            pipe_match = _PIPE_APP_LOG_RE.match(stripped) if match is None else None
            if match is not None:
                timestamp = _logcat_timestamp(match, context)
                pid: int | None = int(match.group("pid"))
                tag = match.group("tag").strip()
                message = match.group("message").strip()
            elif pipe_match is not None:
                timestamp = _pipe_app_timestamp(pipe_match)
                pid = int(pipe_match.group("pid"))
                tag = pipe_match.group("tag").strip()
                message = pipe_match.group("message").strip()
            else:
                fragment = _FRAGMENT_RE.match(stripped)
                if fragment is None or fragment.group("tag").strip() not in _FRAGMENT_TAGS:
                    continue
                timestamp = context.fallback_timestamp()
                pid = None
                tag = fragment.group("tag").strip()
                message = fragment.group("message").strip()

            permission = _match_sensitive_permission(message) if tag in _PERMISSION_TAGS else None
            if permission is not None:
                fields = self._permission_fields(tag, message, permission)
            else:
                fields = self._system_event_fields(tag)

            events.append(
                self.build_event(
                    context=context,
                    timestamp=timestamp,
                    host=context.default_host,
                    raw_log=line,
                    line_number=line_number,
                    actor_pid=pid,
                    **fields,
                )
            )
        return events

    @staticmethod
    def _permission_fields(tag: str, message: str, permission: str) -> dict[str, Any]:
        package = _PACKAGE_RE.search(message)
        uid = _UID_RE.search(message)
        return {
            "action": ActionType.permission_use,
            "outcome": OutcomeType.success if _is_allowed(message) else OutcomeType.unknown,
            "risk_domain": RiskDomain.privacy,
            "actor_user": uid.group("uid") if uid is not None else None,
            "actor_process": package.group("package") if package is not None else None,
            "resource_type": ResourceType.permission,
            "resource_target": f"android.permission.{permission}",
            "metadata": {
                "background": _is_background(message),
                "tag": tag,
                "op": _extract_op(message, permission),
            },
        }

    @staticmethod
    def _system_event_fields(tag: str) -> dict[str, Any]:
        return {
            "action": ActionType.system_event,
            "outcome": OutcomeType.unknown,
            "risk_domain": RiskDomain.neutral,
            "actor_user": None,
            "actor_process": tag or None,
            "resource_type": ResourceType.host,
            "resource_target": None,
            "metadata": {},
        }


def _logcat_timestamp(match: re.Match[str], context: ParseContext) -> datetime:
    hour, minute, second = (int(part) for part in match.group("time").split(":"))
    micros = int((match.group("millis") or "0")[:6].ljust(6, "0"))
    return datetime(
        context.default_year,
        int(match.group("month")),
        int(match.group("day")),
        hour,
        minute,
        second,
        micros,
        tzinfo=timezone.utc,
    )


def _pipe_app_timestamp(match: re.Match[str]) -> datetime:
    hour, minute, second = (int(part) for part in match.group("time").split(":"))
    raw_ms = match.group("millis") or "0"
    micros = int(raw_ms.zfill(3)[:6].ljust(6, "0"))
    return datetime(
        int(match.group("year")),
        int(match.group("month")),
        int(match.group("day")),
        hour,
        minute,
        second,
        micros,
        tzinfo=timezone.utc,
    )


def _match_sensitive_permission(message: str) -> str | None:
    """返回消息中出现的敏感权限短名（优先取 ``permission=`` 字段）。"""
    field = _PERMISSION_FIELD_RE.search(message)
    if field is not None:
        candidate = field.group("permission").rsplit(".", 1)[-1].upper()
        if candidate in _SENSITIVE_PERMISSIONS:
            return candidate
    upper = message.upper()
    for permission in _SENSITIVE_PERMISSIONS:
        if re.search(rf"(?<![A-Z0-9_]){permission}(?![A-Z0-9_])", upper) is not None:
            return permission
    return None


def _is_allowed(message: str) -> bool:
    """``mode=ALLOWING`` / ``granted=true`` / ``access=SUCCEED`` 视为已放行。"""
    lowered = message.lower()
    return "mode=allowing" in lowered or "granted=true" in lowered or "access=succeed" in lowered


def _is_background(message: str) -> bool:
    """后台访问标记：显式 ``while-in-use=false`` 或消息含 ``background``。"""
    return "while-in-use=false" in message or "background" in message.lower()


def _extract_op(message: str, permission: str) -> str:
    """``op=...`` 优先，否则以敏感权限短名作为操作名。"""
    op = _OP_RE.search(message)
    if op is not None:
        return op.group("op")
    return permission


__all__ = ["AndroidLogcatParser"]
