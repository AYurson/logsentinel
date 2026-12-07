"""``syslog`` 解析器：cron 任务执行、设备（摄像头/麦克风）访问与反向 shell 痕迹。

行为优先级为「安全/隐私信号 > 中性基线」：先判定反向 shell 下载执行，再判定
``/dev/video*`` 或 ``/dev/snd*`` 设备捕获，最后才落到 cron 与通用系统事件，
保证同一条告警不会因为 cron 外壳而丢失安全风险域。
"""

from __future__ import annotations

import re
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
from app.parsers.base import (
    BaseLogParser,
    ParseContext,
    clamp_confidence,
    has_timestamp_prefix,
    split_syslog_line,
)

#: ``CRON[pid]: (root) CMD (/usr/local/bin/nightly-backup.sh)``
_CRON_RE = re.compile(r"\((?P<user>[^)]*)\)\s+CMD\s+\((?P<command>.*)\)\s*$")

#: 设备捕获日志中的设备路径（``/dev/video0``、``/dev/snd/pcmC0D0c``）。
_DEVICE_RE = re.compile(r"(?P<path>/dev/(?:video|snd)\S*)")

#: 反向 shell / 管道下载执行特征。
_REVERSE_SHELL_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bbash\s+-i\b"),
    re.compile(r"\bnc\s+-e\b"),
    re.compile(r"/dev/tcp/"),
    re.compile(r"\bcurl\b[^|\n]*\|\s*(?:sudo\s+)?(?:\S*/)?(?:ba|z|da|k)?sh\b"),
    re.compile(r"\bwget\b[^|\n]*\|\s*(?:sudo\s+)?(?:\S*/)?(?:ba|z|da|k)?sh\b"),
)

_SIGNATURE_RE = re.compile(
    r"(?:\bCRON\b|/dev/video|/dev/snd|\bbash\s+-i\b|\bnc\s+-e\b|/dev/tcp/"
    r"|\bcurl\b|\bwget\b|media-syncd)"
)


class SyslogParser(BaseLogParser):
    """Linux 通用系统日志解析器（``source_type=syslog``）。"""

    platform: ClassVar[Platform] = Platform.linux
    source_type: ClassVar[SourceType] = SourceType.syslog

    def can_parse(self, sample_lines: list[str]) -> float:
        lines = self._sample_lines(sample_lines)
        if not lines:
            return 0.0
        header_ratio = sum(1 for line in lines if has_timestamp_prefix(line)) / len(lines)
        signature_ratio = sum(1 for line in lines if _SIGNATURE_RE.search(line)) / len(lines)
        return clamp_confidence(0.2 + 0.45 * header_ratio + 0.2 * signature_ratio)

    def parse_lines(self, lines: list[str], context: ParseContext) -> list[NormalizedEvent]:
        events: list[NormalizedEvent] = []
        for line_number, raw in enumerate(lines, start=1):
            line = raw.rstrip("\n")
            if not line.strip():
                continue

            header = split_syslog_line(line, context)
            if header is None:
                message = line.strip()
                timestamp = context.fallback_timestamp()
                host = context.default_host
                program = ""
                pid: int | None = None
                known_header = False
            else:
                message = header.message
                timestamp = header.timestamp
                host = header.host
                program = header.program
                pid = header.pid
                known_header = True

            fields = self._classify(message, program, known_header=known_header)
            if fields is None:
                continue
            events.append(
                self.build_event(
                    context=context,
                    timestamp=timestamp,
                    host=host,
                    raw_log=line,
                    line_number=line_number,
                    actor_pid=pid,
                    **fields,
                )
            )
        return events

    def _classify(self, message: str, program: str, *, known_header: bool) -> dict[str, Any] | None:
        for pattern in _REVERSE_SHELL_PATTERNS:
            if pattern.search(message) is not None:
                return {
                    "action": ActionType.process_exec,
                    "outcome": OutcomeType.success,
                    "risk_domain": RiskDomain.security,
                    "actor_user": None,
                    "actor_process": program or None,
                    "resource_type": ResourceType.process,
                    "resource_target": message,
                    "metadata": {},
                }

        device = _DEVICE_RE.search(message)
        if device is not None:
            return {
                "action": ActionType.device_access,
                "outcome": OutcomeType.success,
                "risk_domain": RiskDomain.privacy,
                "actor_user": None,
                "actor_process": program or None,
                "resource_type": ResourceType.device,
                "resource_target": device.group("path"),
                "metadata": {},
            }

        cron = _CRON_RE.search(message)
        if cron is not None:
            command = cron.group("command").strip()
            return {
                "action": ActionType.process_exec,
                "outcome": OutcomeType.success,
                "risk_domain": RiskDomain.neutral,
                "actor_user": cron.group("user").strip() or None,
                "actor_process": program or "CRON",
                "resource_type": ResourceType.process,
                "resource_target": command,
                "metadata": {"command": command, "trigger": "cron"},
            }

        if not known_header:
            return None

        return {
            "action": ActionType.system_event,
            "outcome": OutcomeType.unknown,
            "risk_domain": RiskDomain.neutral,
            "actor_user": None,
            "actor_process": program or None,
            "resource_type": ResourceType.host,
            "resource_target": None,
            "metadata": {},
        }


__all__ = ["SyslogParser"]
