"""检测与关联引擎层：YAML 规则加载、规则评估、跨日志关联、接入管道。

模块边界：
    rule_loader  规则模型与 YAML 加载（含库内覆盖）
    rule_engine  单条 / 滑动窗口 / 时序链三类规则评估
    correlator   多阶段攻击链关联
    pipeline     解析 → 规则 → 关联 → 持久化的端到端编排
"""

from app.engine.correlator import IncidentCandidate, IncidentCorrelator
from app.engine.pipeline import IngestionPipeline, PipelineResult
from app.engine.rule_engine import AlertCandidate, RuleEngine
from app.engine.rule_loader import (
    CorrelationStageConfig,
    RuleDefinition,
    RuleMatchConfig,
    load_rules_from_dir,
    load_rules_with_overrides,
)

__all__ = [
    "AlertCandidate",
    "CorrelationStageConfig",
    "IncidentCandidate",
    "IncidentCorrelator",
    "IngestionPipeline",
    "PipelineResult",
    "RuleDefinition",
    "RuleEngine",
    "RuleMatchConfig",
    "load_rules_from_dir",
    "load_rules_with_overrides",
]
