"""``audit.log`` 解析器：按 ``msg=audit(<epoch>.<ms>:<serial>)`` 聚合多行审计记录。

真实 auditd 日志由 ``SYSCALL`` / ``CWD`` / ``PATH`` / ``PROCTITLE`` 多条记录组成，
共享同一 ``serial`` 且无 ``hostname`` 字段（主机名由 ``context.default_host`` 提供）；
``syscall`` / ``uid`` / ``auid`` / ``serial`` 在 ``metadata`` 中保留原始字符串，
便于 YAML 规则的 ``metadata_regex`` 直接匹配。
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Any, ClassVar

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

#: ``msg=audit(1750000000.123:456)``——分组键（epoch, 毫秒, serial）。
_AUDIT_ID_RE = re.compile(
    r"msg=audit\((?P<epoch>\d+)(?:\.(?P<msec>\d+))?:(?P<serial>\d+)\)"
)
_AUDIT_TYPE_RE = re.compile(r"\btype=(?P<type>[A-Z0-9_]+)")
_AUDIT_KV_RE = re.compile(r'(?P<key>[A-Za-z0-9_]+)=(?P<value>"(?:[^"\\]|\\.)*"|\S+)')
_PATH_HEX_RE = re.compile(r"[0-9A-Fa-f]+")

#: 打开类系统调用（openat / open）。
_SYSCALL_OPEN = frozenset({"257", "2"})
#: execve。
_SYSCALL_EXEC = frozenset({"59"})

_DEVICE_PREFIX = "/dev/"
#: 隐私/高敏路径标记（注意：``/etc/ssh/ssh_host_*`` 不应命中，故只匹配 ``.ssh/id_``）。
_PRIVACY_PATH_MARKERS = (".ssh/id_", "/etc/shadow", "Login Data", "logins.json", "/Documents/")


class AuditdParser(BaseLogParser):
    """Linux 内核审计日志解析器（``source_type=auditd``）。"""

    platform: ClassVar[Platform] = Platform.linux
    source_type: ClassVar[SourceType] = SourceType.auditd

    def can_parse(self, sample_lines: list[str]) -> float:
        lines = self._sample_lines(sample_lines)
        if not lines:
            return 0.0
        id_hits = sum(1 for line in lines if _AUDIT_ID_RE.search(line))
        if id_hits == 0:
            return 0.0
        type_hits = sum(1 for line in lines if _AUDIT_TYPE_RE.search(line))
        return clamp_confidence(0.4 + 0.4 * (id_hits / len(lines)) + 0.2 * (type_hits / len(lines)))

    def parse_lines(self, lines: list[str], context: ParseContext) -> list[NormalizedEvent]:
        events: list[NormalizedEvent] = []
        for key, group in self._group_records(lines):
            event = self._build_group(key, group, context)
            if event is not None:
                events.append(event)
        return events

    @staticmethod
    def _group_records(
        lines: list[str],
    ) -> list[tuple[tuple[str, str, str], list[tuple[int, str]]]]:
        """把连续、共享 ``msg=audit(...)`` 键的行切成记录组；无 serial 的孤立行跳过。"""
        groups: list[tuple[tuple[str, str, str], list[tuple[int, str]]]] = []
        current_key: tuple[str, str, str] | None = None
        current_group: list[tuple[int, str]] = []
        for line_number, raw in enumerate(lines, start=1):
            line = raw.rstrip("\n")
            if not line.strip():
                continue
            match = _AUDIT_ID_RE.search(line)
            if match is None:
                # 无法确定归属与时间：跳过孤立行（不打断当前组）
                continue
            key = (match.group("epoch"), match.group("msec") or "0", match.group("serial"))
            if current_key is not None and key != current_key:
                groups.append((current_key, current_group))
                current_group = []
            current_key = key
            current_group.append((line_number, line))
        if current_key is not None:
            groups.append((current_key, current_group))
        return groups

    def _build_group(
        self,
        key: tuple[str, str, str],
        group: list[tuple[int, str]],
        context: ParseContext,
    ) -> NormalizedEvent | None:
        epoch, msec, serial = key
        records: dict[str, dict[str, str]] = {}
        paths: list[tuple[str | None, str]] = []
        raw_lines: list[str] = []

        for _, text in group:
            raw_lines.append(text)
            fields = _parse_audit_fields(text)
            record_type = (fields.get("type") or "").upper()
            if record_type:
                records.setdefault(record_type, fields)
            if record_type == "PATH":
                name = _decode_path(fields.get("name"))
                if name:
                    paths.append((fields.get("nametype"), name))

        syscall_fields = records.get("SYSCALL", {})
        syscall = syscall_fields.get("syscall")
        success = syscall_fields.get("success")
        if success == "yes":
            outcome = OutcomeType.success
        elif success == "no":
            outcome = OutcomeType.failure
        else:
            outcome = OutcomeType.unknown

        path = _pick_path(paths)
        exe = _clean_value(syscall_fields.get("exe"))
        cwd = _decode_path(records.get("CWD", {}).get("cwd"))
        proctitle = _decode_proctitle(records.get("PROCTITLE", {}).get("proctitle"))
        actor_user = context.resolve_uid(syscall_fields.get("auid")) or context.resolve_uid(
            syscall_fields.get("uid")
        )
        private = path is not None and _is_privacy_path(path)

        if path is not None and path.startswith(_DEVICE_PREFIX):
            action = ActionType.device_access
            resource_type = ResourceType.device
            risk_domain = RiskDomain.privacy
        elif syscall in _SYSCALL_EXEC:
            action = ActionType.process_exec
            resource_type = ResourceType.process
            risk_domain = RiskDomain.privacy if private else RiskDomain.neutral
        elif syscall in _SYSCALL_OPEN:
            action = ActionType.file_read
            resource_type = ResourceType.file
            risk_domain = RiskDomain.privacy if private else RiskDomain.neutral
        else:
            action = ActionType.system_event
            resource_type = ResourceType.file if path is not None else ResourceType.host
            risk_domain = RiskDomain.privacy if private else RiskDomain.neutral

        resource_target = path
        if resource_target is None and action == ActionType.process_exec:
            resource_target = exe

        metadata = {
            "syscall": syscall,
            "tty": syscall_fields.get("tty"),
            "exe": exe,
            "cwd": cwd,
            "serial": serial,
            "uid": syscall_fields.get("uid"),
            "auid": syscall_fields.get("auid"),
            "proctitle": proctitle,
        }

        return self.build_event(
            context=context,
            timestamp=_audit_timestamp(epoch, msec),
            host=context.default_host,
            raw_log="\n".join(raw_lines),
            line_number=group[0][0],
            actor_user=actor_user,
            actor_process=_clean_value(syscall_fields.get("comm")),
            actor_pid=_to_int(syscall_fields.get("pid")),
            action=action,
            resource_type=resource_type,
            resource_target=resource_target,
            outcome=outcome,
            risk_domain=risk_domain,
            metadata=metadata,
        )


def _parse_audit_fields(text: str) -> dict[str, str]:
    """抽取 ``key=value`` 字段（支持双引号包裹值），同名键保留首次出现。"""
    fields: dict[str, str] = {}
    for match in _AUDIT_KV_RE.finditer(text):
        fields.setdefault(match.group("key"), _clean_value(match.group("value")) or "")
    return fields


def _clean_value(value: str | None) -> str | None:
    """去引号并归一化空值占位（``(null)`` / 空串）。"""
    if value is None:
        return None
    text = value.strip()
    if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
        text = text[1:-1].replace('\\"', '"')
    if text in {"", "(null)", "?"}:
        return None
    return text


def _decode_path(value: str | None) -> str | None:
    """解析 PATH/CWD 名称；少数内核配置下路径以十六进制编码，解码后以 ``/`` 开头才采用。"""
    text = _clean_value(value)
    if text is None:
        return None
    if len(text) >= 16 and len(text) % 2 == 0 and _PATH_HEX_RE.fullmatch(text):
        try:
            decoded = (
                bytes.fromhex(text).replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
            )
        except ValueError:
            return text
        if decoded.startswith("/"):
            return decoded
    return text


def _decode_proctitle(value: str | None) -> str | None:
    """解码 ``PROCTITLE`` 十六进制 ASCII，``\\x00`` 转空格（未编码时按明文返回）。"""
    text = _clean_value(value)
    if text is None:
        return None
    if len(text) % 2 == 0 and _PATH_HEX_RE.fullmatch(text):
        try:
            decoded = bytes.fromhex(text)
        except ValueError:
            return text
        return decoded.replace(b"\x00", b" ").decode("utf-8", errors="replace").strip() or None
    return text.replace("\x00", " ").strip() or None


def _pick_path(paths: list[tuple[str | None, str]]) -> str | None:
    """优先取 ``nametype=NORMAL`` 的目标路径，否则退回首个 PATH 记录。"""
    for nametype, name in paths:
        if (nametype or "").upper() == "NORMAL":
            return name
    return paths[0][1] if paths else None


def _is_privacy_path(path: str) -> bool:
    return any(marker in path for marker in _PRIVACY_PATH_MARKERS)


def _audit_timestamp(epoch: str, msec: str) -> datetime:
    """``epoch`` 秒 + ``毫秒`` → timezone-aware UTC。"""
    seconds = int(epoch)
    fraction = (msec or "0")[:6].ljust(6, "0")
    return datetime.fromtimestamp(seconds, tz=timezone.utc) + timedelta(microseconds=int(fraction))


def _to_int(value: str | None) -> int | None:
    if value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


__all__ = ["AuditdParser"]
