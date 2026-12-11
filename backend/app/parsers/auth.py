"""``auth.log`` 解析器：SSH 认证、``sudo`` 提权、``su`` 会话与账户变更。

输出字段严格对齐 ``docs/plan-phase2.md`` 第 1 节 ``AuthLogParser`` 契约：
``Failed password`` / ``Accepted`` / ``sudo`` / 账户管理命令各自映射到固定行为动词，
其余可解析的标准 syslog 行降级为中性 ``system_event``。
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

_FAILED_PASSWORD_RE = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+)"
    r" from (?P<ip>[0-9A-Fa-f.:]+) port (?P<port>\d+)"
)
#: ``sshd(pam_unix)[19939]: authentication failure; logname= uid=0 ... rhost=218.188.2.4 [user=root]``
_PAM_AUTH_FAIL_RE = re.compile(
    r"authentication failure;.*?\brhost=(?P<rhost>\S+)(?:.*?\buser=(?P<user>\S+))?"
)
_ACCEPTED_RE = re.compile(
    r"Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>[0-9A-Fa-f.:]+) port (?P<port>\d+)"
)
#: ``sudo: <user> : TTY=pts/0 ; PWD=/home/x ; USER=root ; COMMAND=/usr/bin/...``
_SUDO_RE = re.compile(
    r"(?P<user>[A-Za-z0-9_.\-]+)\s*:\s*TTY=(?P<tty>[^;\s]*)\s*;\s*PWD=(?P<pwd>[^;]*?)\s*;"
    r"\s*USER=(?P<target>[^;\s]+)\s*;\s*COMMAND=(?P<command>.*)$"
)
#: ``pam_unix(su:session): session opened for user root(uid=0) by bob(uid=1003)``
_SU_SESSION_RE = re.compile(
    r"session opened for user (?P<target>\S+?)(?:\(uid=(?P<uid>\d+)\))?"
    r" by (?P<actor>\S+?)(?:\(uid=(?P<actor_uid>\d+)\))?\s*$"
)
_ACCOUNT_NAME_RE = re.compile(
    r"^(?P<program>useradd|usermod|userdel|groupadd|groupmod|groupdel"
    r"|passwd|chpasswd|chsh|chfn|gpasswd)\b"
)
_IP_PORT_RE = re.compile(r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+port\s+\d+")

_ACCOUNT_CHANGE_PROGRAMS = frozenset(
    {
        "useradd",
        "usermod",
        "userdel",
        "groupadd",
        "groupmod",
        "groupdel",
        "passwd",
        "chpasswd",
        "chsh",
        "chfn",
        "gpasswd",
    }
)

#: 非 ``su`` 程序名但消息体属于 su PAM 会话的情况（``su-l`` 为 login shell 变体）。
_SU_PROGRAMS = frozenset({"su", "su-l"})

_SIGNATURE_RE = re.compile(
    r"(?:\bsshd\b|\bsudo\b|\bsu\b|pam_unix|Failed password|Accepted \w+ for"
    r"|session opened for user|Connection closed by|useradd|usermod|userdel|systemd-logind)"
)

_ACCOUNT_TARGET_PATTERNS = (
    re.compile(r'\bname="?([^",\s]+)"?'),
    re.compile(r"\badd '([^']+)'"),
    re.compile(r"'([^']+)'"),
    re.compile(r"\bfor (?:user )?([A-Za-z0-9_.\-]+)"),
)


class AuthLogParser(BaseLogParser):
    """Linux 认证日志解析器（``source_type=auth``）。"""

    platform: ClassVar[Platform] = Platform.linux
    source_type: ClassVar[SourceType] = SourceType.auth

    def can_parse(self, sample_lines: list[str]) -> float:
        lines = self._sample_lines(sample_lines)
        if not lines:
            return 0.0
        header_ratio = sum(1 for line in lines if has_timestamp_prefix(line)) / len(lines)
        signature_ratio = sum(1 for line in lines if _SIGNATURE_RE.search(line)) / len(lines)
        return clamp_confidence(0.1 + 0.3 * header_ratio + 0.55 * signature_ratio)

    def parse_lines(self, lines: list[str], context: ParseContext) -> list[NormalizedEvent]:
        events: list[NormalizedEvent] = []
        for line_number, raw in enumerate(lines, start=1):
            line = raw.rstrip("\n")
            if not line.strip():
                continue

            header = split_syslog_line(line, context)
            if header is None:
                # 无时间戳的裸消息（如单测直接喂 ``su: pam_unix(...)``）：仅在命中特征时保留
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

    def _classify(
        self, message: str, program: str, *, known_header: bool
    ) -> dict[str, Any] | None:
        sudo = _SUDO_RE.search(message)
        if sudo is not None:
            command = sudo.group("command").strip()
            return {
                "action": ActionType.privilege_escalation,
                "outcome": OutcomeType.success,
                "risk_domain": RiskDomain.security,
                "actor_user": sudo.group("user"),
                "actor_process": "sudo",
                "resource_type": ResourceType.process,
                "resource_target": command,
                "metadata": {
                    "tty": sudo.group("tty"),
                    "pwd": sudo.group("pwd"),
                    "target_user": sudo.group("target").strip(),
                    "command": command,
                },
            }

        failed = _FAILED_PASSWORD_RE.search(message)
        if failed is not None:
            user = failed.group("user")
            return {
                "action": ActionType.auth_failed,
                "outcome": OutcomeType.failure,
                "risk_domain": RiskDomain.security,
                "actor_user": user,
                "actor_process": program or "sshd",
                "source_ip": failed.group("ip"),
                "resource_type": ResourceType.account,
                "resource_target": user,
                "metadata": {"auth_method": "password", "port": int(failed.group("port"))},
            }

        pam_failed = _PAM_AUTH_FAIL_RE.search(message)
        if pam_failed is not None:
            user = pam_failed.group("user") or "unknown"
            return {
                "action": ActionType.auth_failed,
                "outcome": OutcomeType.failure,
                "risk_domain": RiskDomain.security,
                "actor_user": user,
                "actor_process": program or "sshd",
                "source_ip": pam_failed.group("rhost"),
                "resource_type": ResourceType.account,
                "resource_target": user,
                "metadata": {"auth_method": "pam"},
            }

        accepted = _ACCEPTED_RE.search(message)
        if accepted is not None:
            user = accepted.group("user")
            method = accepted.group("method")
            return {
                "action": ActionType.auth_success,
                "outcome": OutcomeType.success,
                "risk_domain": RiskDomain.security,
                "actor_user": user,
                "actor_process": program or "sshd",
                "source_ip": accepted.group("ip"),
                "resource_type": ResourceType.account,
                "resource_target": user,
                "metadata": {"auth_method": method, "port": int(accepted.group("port"))},
            }

        account_program = program if program in _ACCOUNT_CHANGE_PROGRAMS else ""
        if not account_program:
            account_match = _ACCOUNT_NAME_RE.match(message)
            if account_match is not None:
                account_program = account_match.group("program")
        if account_program:
            return {
                "action": ActionType.account_change,
                "outcome": (
                    OutcomeType.failure if "fail" in message.lower() else OutcomeType.success
                ),
                "risk_domain": RiskDomain.security,
                "actor_user": None,
                "actor_process": account_program,
                "resource_type": ResourceType.account,
                "resource_target": _account_target(message),
                "metadata": {},
            }

        if program in _SU_PROGRAMS or "su:session" in message or "su-l:session" in message:
            session = _SU_SESSION_RE.search(message)
            if session is not None:
                # actor 取 ``by`` 之后的用户名，不用行内 ``uid`` 反查（uid 是目标账户的）
                return {
                    "action": ActionType.privilege_escalation,
                    "outcome": OutcomeType.success,
                    "risk_domain": RiskDomain.security,
                    "actor_user": session.group("actor"),
                    "actor_process": program or "su",
                    "resource_type": ResourceType.account,
                    "resource_target": session.group("target"),
                    "metadata": {},
                }

        if not known_header and _SIGNATURE_RE.search(message) is None:
            return None

        ip_port = _IP_PORT_RE.search(message)
        return {
            "action": ActionType.system_event,
            "outcome": OutcomeType.unknown,
            "risk_domain": RiskDomain.neutral,
            "actor_user": None,
            "actor_process": program or None,
            "source_ip": ip_port.group("ip") if ip_port is not None else None,
            "resource_type": ResourceType.account,
            "resource_target": None,
            "metadata": {},
        }


def _account_target(message: str) -> str | None:
    """从账户管理消息中提取被操作的用户/组名。"""
    for pattern in _ACCOUNT_TARGET_PATTERNS:
        match = pattern.search(message)
        if match is not None:
            candidate = match.group(1).strip()
            if candidate:
                return candidate
    return None


__all__ = ["AuthLogParser"]
