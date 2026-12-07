"""领域层：平台无关的事件模型与行为语义枚举。"""

from app.domain.models import (
    ActionType,
    IncidentStatus,
    NormalizedEvent,
    OutcomeType,
    Platform,
    ResourceType,
    RiskDomain,
    Severity,
    SourceType,
    utcnow,
)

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
