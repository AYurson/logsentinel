"""解析器基类与共享解析工具。

``ParseContext`` 承载批次级共享信息（默认主机、默认年份、UID → 用户名映射），
``BaseLogParser`` 定义所有日志源解析器的抽象契约。

三个 Linux 日志源（``auth`` / ``syslog`` / ``auditd``）共用 RFC3164 与 ISO8601 行首
时间戳、``program[pid]: message`` 头部解析逻辑，统一收在此处，避免在各解析器内重复实现。
"""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, ClassVar, Final

from pydantic import BaseModel, ConfigDict, Field

from app.domain.models import NormalizedEvent, Platform, SourceType

#: 默认 UID → 用户名映射（auditd ``auid``/``uid`` 解析用；未知 UID 回退 ``uid:<uid>``）。
DEFAULT_UID_MAP: Final[dict[int, str]] = {0: "root", 1000: "alice", 1001: "bob", 1002: "dave"}

#: audit 中表示「未设置 auid」的哨兵值，解析时回退到 ``uid``。
AUDIT_UID_UNSET: Final[int] = 4294967295

_MONTHS: Final[dict[str, int]] = {
    "Jan": 1,
    "Feb": 2,
    "Mar": 3,
    "Apr": 4,
    "May": 5,
    "Jun": 6,
    "Jul": 7,
    "Aug": 8,
    "Sep": 9,
    "Oct": 10,
    "Nov": 11,
    "Dec": 12,
}

#: ISO8601 行首时间戳（``2026-06-28T02:14:03.123+00:00`` / ``...Z`` / ``...,123``）。
_ISO8601_RE = re.compile(
    r"^(?P<stamp>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?)"
)

#: RFC3164 行首时间戳（``Dec  1 02:14:03``）——日期段存在双空格补齐，故用 ``\s+``。
_RFC3164_RE = re.compile(
    r"^(?P<month>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+"
    r"(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})"
)

#: 无需 ``ParseContext`` 即可判断「行以受支持时间戳开头」的粗匹配（供 ``can_parse`` 打分）。
_TIMESTAMP_PREFIX_RE = re.compile(
    r"^(?:\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}"
    r"|(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
)

#: ``program[pid]: message`` 头部。
_PROGRAM_PREFIX_RE = re.compile(
    r"^(?P<program>[A-Za-z0-9_./+\-]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<message>.*)$"
)


def clamp_confidence(value: float) -> float:
    """把置信度收敛到 ``[0.0, 1.0]``。"""
    return max(0.0, min(1.0, value))


def has_timestamp_prefix(line: str) -> bool:
    """行是否以受支持的时间戳开头（只判断形状，不解析具体时间）。"""
    return bool(line) and _TIMESTAMP_PREFIX_RE.match(line.lstrip()) is not None


def to_utc(value: datetime) -> datetime:
    """把任意 ``datetime`` 归一化为 timezone-aware UTC。"""
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def split_timestamp(line: str, context: ParseContext) -> tuple[datetime | None, str]:
    """剥离行首时间戳，返回 ``(UTC 时间, 剩余文本)``；无法识别时返回 ``(None, 原文)``。

    RFC3164 日志不含年份，用 ``context.default_year`` 补齐；ISO8601 自带年份与时区。
    """
    text = line.lstrip()
    iso = _ISO8601_RE.match(text)
    if iso is not None:
        raw = iso.group("stamp").replace(",", ".").replace("Z", "+00:00")
        try:
            return to_utc(datetime.fromisoformat(raw)), text[iso.end() :]
        except ValueError:
            pass

    rfc = _RFC3164_RE.match(text)
    if rfc is not None:
        hour, minute, second = (int(part) for part in rfc.group("time").split(":"))
        try:
            stamp = datetime(
                context.default_year,
                _MONTHS[rfc.group("month")],
                int(rfc.group("day")),
                hour,
                minute,
                second,
                tzinfo=timezone.utc,
            )
        except ValueError:
            return None, line
        return stamp, text[rfc.end() :]

    return None, line


@dataclass(frozen=True, slots=True)
class SyslogHeader:
    """syslog 行头部：时间戳 + 主机 + ``program[pid]`` + 正文。"""

    timestamp: datetime
    host: str
    program: str
    pid: int | None
    message: str


def split_syslog_line(line: str, context: ParseContext) -> SyslogHeader | None:
    """拆解 ``<时间戳> <host?> <program>[<pid>]: <message>``；无时间戳则返回 ``None``。

    主机名可省略（如 ``su: ...``），此时 ``host`` 取 ``context.default_host``。
    """
    timestamp, remainder = split_timestamp(line, context)
    if timestamp is None:
        return None

    body = remainder.strip()
    host = context.default_host
    match = _PROGRAM_PREFIX_RE.match(body)
    if match is None:
        head, separator, tail = body.partition(" ")
        candidate = tail.lstrip()
        if separator and candidate:
            match = _PROGRAM_PREFIX_RE.match(candidate)
            if match is not None:
                host = head

    if match is None:
        return SyslogHeader(timestamp=timestamp, host=host, program="", pid=None, message=body)

    raw_pid = match.group("pid")
    return SyslogHeader(
        timestamp=timestamp,
        host=host,
        program=match.group("program"),
        pid=int(raw_pid) if raw_pid else None,
        message=match.group("message").strip(),
    )


class ParseContext(BaseModel):
    """批次级解析上下文：默认主机、默认年份与 UID → 用户名映射。"""

    model_config = ConfigDict(extra="ignore")

    batch_id: str
    default_host: str = "ubuntu-soc"
    default_year: int = 2026
    uid_map: dict[int, str] = Field(default_factory=lambda: dict(DEFAULT_UID_MAP))

    def resolve_uid(self, raw: str | int | None) -> str | None:
        """把 ``auid`` / ``uid`` 原始值解析成用户名；哨兵值 ``4294967295`` 视为未设置。"""
        if raw is None:
            return None
        text = str(raw).strip()
        if not text or text in {"-1", "unset", "(null)"}:
            return None
        try:
            uid = int(text)
        except ValueError:
            return text
        if uid == AUDIT_UID_UNSET:
            return None
        return self.uid_map.get(uid, f"uid:{uid}")

    def fallback_timestamp(self) -> datetime:
        """缺少时间戳时的确定性兜底时间（默认年份 1 月 1 日 00:00:00 UTC）。"""
        return datetime(self.default_year, 1, 1, tzinfo=timezone.utc)


class BaseLogParser(ABC):
    """日志解析器抽象基类：声明平台/来源类型，暴露识別与解析两项契约。"""

    platform: ClassVar[Platform]
    source_type: ClassVar[SourceType]

    @abstractmethod
    def can_parse(self, sample_lines: list[str]) -> float:
        """返回 ``0.0 ~ 1.0`` 的置信度，表示本解析器对样例行格式的适配程度。"""

    @abstractmethod
    def parse_lines(self, lines: list[str], context: ParseContext) -> list[NormalizedEvent]:
        """把原始行解析为归一化事件列表；无法识别的行跳过，不抛异常。"""

    def build_event(
        self,
        *,
        context: ParseContext,
        timestamp: datetime,
        host: str,
        raw_log: str,
        line_number: int,
        **fields: Any,
    ) -> NormalizedEvent:
        """用解析器自身的 ``platform`` / ``source_type`` 组装归一化事件。"""
        return NormalizedEvent(
            batch_id=context.batch_id,
            timestamp=timestamp,
            platform=self.platform,
            source_type=self.source_type,
            host=host,
            raw_log=raw_log,
            line_number=line_number,
            **fields,
        )

    @staticmethod
    def _sample_lines(sample_lines: list[str]) -> list[str]:
        """过滤空行供 ``can_parse`` 打分（最多 500 行，避免超长样本拖慢识别）。"""
        return [line for line in sample_lines if line and line.strip()][:500]


__all__ = [
    "AUDIT_UID_UNSET",
    "BaseLogParser",
    "DEFAULT_UID_MAP",
    "ParseContext",
    "SyslogHeader",
    "clamp_confidence",
    "has_timestamp_prefix",
    "split_syslog_line",
    "split_timestamp",
    "to_utc",
]
