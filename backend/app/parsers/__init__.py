"""插件化日志解析器层：Linux（``auth`` / ``syslog`` / ``auditd``）与 Android（``logcat``）。"""

from app.parsers.android_logcat import AndroidLogcatParser
from app.parsers.auditd import AuditdParser
from app.parsers.auth import AuthLogParser
from app.parsers.base import (
    DEFAULT_UID_MAP,
    BaseLogParser,
    ParseContext,
    SyslogHeader,
    has_timestamp_prefix,
    split_syslog_line,
)
from app.parsers.registry import ParserRegistry, create_default_registry
from app.parsers.syslog import SyslogParser

__all__ = [
    "AndroidLogcatParser",
    "AuditdParser",
    "AuthLogParser",
    "BaseLogParser",
    "DEFAULT_UID_MAP",
    "ParseContext",
    "ParserRegistry",
    "SyslogHeader",
    "SyslogParser",
    "create_default_registry",
    "has_timestamp_prefix",
    "split_syslog_line",
]
