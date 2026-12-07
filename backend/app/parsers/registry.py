"""解析器注册表：按日志源类型检索解析器，并按置信度自动识别日志格式。"""

from __future__ import annotations

from app.domain.models import SourceType
from app.parsers.android_logcat import AndroidLogcatParser
from app.parsers.auditd import AuditdParser
from app.parsers.auth import AuthLogParser
from app.parsers.base import BaseLogParser
from app.parsers.syslog import SyslogParser


class ParserRegistry:
    """``source_type`` → 解析器实例的注册表。

    同一 ``source_type`` 重复注册时后者覆盖前者（便于扩展与测试替换）；
    ``detect_and_get`` 置信度并列时保留先注册者，保证识别结果确定。
    """

    def __init__(self) -> None:
        self._parsers: dict[SourceType, BaseLogParser] = {}

    def register(self, parser: BaseLogParser) -> None:
        """注册（或覆盖）一个解析器。"""
        self._parsers[_as_source_type(parser.source_type)] = parser

    def get(self, source_type: str | SourceType) -> BaseLogParser:
        """按来源类型取解析器；未注册时抛 ``KeyError``。"""
        key = _as_source_type(source_type)
        try:
            return self._parsers[key]
        except KeyError:
            raise KeyError(f"未注册的日志源类型: {source_type!r}") from None

    def detect_and_get(self, sample_lines: list[str], min_confidence: float = 0.3) -> BaseLogParser:
        """按 ``can_parse`` 置信度选出最匹配的解析器；无达标者抛 ``ValueError``。"""
        best: BaseLogParser | None = None
        best_score = 0.0
        for parser in self._parsers.values():
            try:
                score = float(parser.can_parse(sample_lines))
            except Exception:  # noqa: BLE001 - 打分异常不应中断自动识别
                score = 0.0
            score = max(0.0, min(1.0, score))
            if score > best_score:
                best, best_score = parser, score
        if best is None or best_score < min_confidence:
            raise ValueError(f"无法以 confidence>={min_confidence} 识别日志格式")
        return best

    def list_capabilities(self) -> list[dict[str, str]]:
        """列出已注册解析器的平台、来源类型与类名。"""
        return [
            {
                "platform": _enum_value(parser.platform),
                "source_type": _as_source_type(parser.source_type).value,
                "parser_class": type(parser).__name__,
            }
            for parser in self._parsers.values()
        ]

    def __len__(self) -> int:
        return len(self._parsers)

    def __contains__(self, source_type: object) -> bool:
        try:
            return _as_source_type(source_type) in self._parsers  # type: ignore[arg-type]
        except (KeyError, TypeError):
            return False


def _as_source_type(value: object) -> SourceType:
    if isinstance(value, SourceType):
        return value
    try:
        return SourceType(str(value))
    except ValueError as exc:
        raise KeyError(f"未知的日志源类型: {value!r}") from exc


def _enum_value(value: object) -> str:
    return getattr(value, "value", str(value))


def create_default_registry() -> ParserRegistry:
    """构造默认注册表：Linux ``auth`` / ``syslog`` / ``auditd`` 与 Android ``logcat``。"""
    registry = ParserRegistry()
    for parser in (AuthLogParser(), SyslogParser(), AuditdParser(), AndroidLogcatParser()):
        registry.register(parser)
    return registry


__all__ = ["ParserRegistry", "create_default_registry"]
