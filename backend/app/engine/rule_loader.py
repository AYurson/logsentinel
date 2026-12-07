"""YAML 规则加载器与规则领域模型（Pydantic v2）。

职责
----
1. 用 ``RuleDefinition`` 精确建模 ``backend/rules/*.yaml`` 的统一字段契约
   （见 ``docs/plan-phase2.md`` 第 2 节）：``single`` / ``threshold`` /
   ``sequence`` / ``correlation`` 四类规则共用同一模型。
2. ``load_rules_from_dir`` 按文件名排序加载目录下的 ``*.yaml``，并校验规则 ID 全局唯一
   （跨文件重复直接抛错——规则重复会让同一事件产出双份告警）。
3. 提供两条持久化桥梁：
   * ``RuleDefinition.to_orm()`` / ``to_config_payload()`` → 写入 ``rules`` 表；
   * ``apply_database_overrides()`` → 用库内 ``enabled`` / ``severity`` 以及
     ``config_json`` 中的 ``threshold`` / ``window_seconds`` / ``cooldown_seconds``
     覆盖 YAML 默认值（支持前端在线启停与调参）。

设计要点
--------
* 模型统一 ``extra="ignore"``：YAML 未来新增字段不会让服务启动失败。
* 标量容错：YAML 允许 ``source_type: auth`` 与 ``source_type: [auth, syslog]`` 两种写法，
  也允许 ``resource_target_glob`` 写成单字符串，加载期统一归一化为列表。
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Sequence

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.repositories.orm_models import RuleORM

#: 规则类型白名单（``correlation`` 由关联引擎消费，其余由 ``RuleEngine`` 消费）。
RULE_TYPES: frozenset[str] = frozenset({"single", "threshold", "sequence", "correlation"})

#: 允许被库内 ``config_json`` 覆盖的运行期参数。
OVERRIDABLE_CONFIG_KEYS: tuple[str, ...] = ("window_seconds", "threshold", "cooldown_seconds")


def _as_list(value: Any) -> Any:
    """把 ``None`` / 标量 / 序列统一成列表（标量包成单元素列表）。"""
    if value is None:
        return None
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple, set)):
        return list(value)
    return [value]


class RuleMatchConfig(BaseModel):
    """``match`` 条件块：全部条件为「与」关系，列表型条件内部为「或」关系。"""

    model_config = ConfigDict(extra="ignore")

    source_type: str | list[str] | None = None
    action: str | list[str] | None = None
    outcome: str | None = None
    resource_target_glob: list[str] | None = None
    resource_target_regex: list[str] | None = None
    metadata_regex: dict[str, str | list[str]] | None = None
    metadata_equals: dict[str, Any] | None = None
    exclude_actor_process: list[str] | None = None
    exclude_resource_target_regex: list[str] | None = None
    #: ``[start_hour, end_hour)`` 左闭右开；``start > end`` 表示跨午夜窗口。
    hour_range_utc: tuple[int, int] | None = None

    @field_validator(
        "resource_target_glob",
        "resource_target_regex",
        "exclude_actor_process",
        "exclude_resource_target_regex",
        mode="before",
    )
    @classmethod
    def _wrap_scalar_patterns(cls, value: Any) -> Any:
        return _as_list(value)

    @field_validator("metadata_regex", mode="before")
    @classmethod
    def _wrap_metadata_regex(cls, value: Any) -> Any:
        if isinstance(value, dict):
            return {key: _as_list(item) or [] for key, item in value.items()}
        return value


class CorrelationStageConfig(BaseModel):
    """关联规则的一个攻击阶段：阶段名 + 可归入该阶段的规则 ID 列表。"""

    model_config = ConfigDict(extra="ignore")

    stage_name: str
    rule_ids: list[str] = Field(default_factory=list)

    @field_validator("rule_ids", mode="before")
    @classmethod
    def _wrap_rule_ids(cls, value: Any) -> Any:
        return _as_list(value) or []


class RuleDefinition(BaseModel):
    """一条 YAML 检测 / 关联规则的完整定义。"""

    model_config = ConfigDict(extra="ignore")

    id: str
    name: str
    enabled: bool = True
    platform: str = "linux"
    risk_domain: str = "neutral"
    severity: str = "medium"
    stage: str | None = None
    #: ``single`` / ``threshold`` / ``sequence`` / ``correlation``
    type: str = "single"
    match: RuleMatchConfig | None = None
    group_by: list[str] = Field(default_factory=list)
    window_seconds: int | None = None
    threshold: int | None = None
    cooldown_seconds: int = 0
    precondition_rule_id: str | None = None
    group_by_entity: list[str] = Field(default_factory=list)
    link_keys: list[str] = Field(default_factory=list)
    sequence_rules: list[CorrelationStageConfig] = Field(default_factory=list)
    min_stages_matched: int = 1
    summary_template: str = ""
    description: str = ""
    remediation: list[str] = Field(default_factory=list)

    @field_validator("group_by", "group_by_entity", "link_keys", "remediation", mode="before")
    @classmethod
    def _wrap_str_lists(cls, value: Any) -> Any:
        return _as_list(value) or []

    @field_validator("type", mode="after")
    @classmethod
    def _validate_type(cls, value: str) -> str:
        normalized = value.strip().lower()
        if normalized not in RULE_TYPES:
            raise ValueError(f"未知规则类型: {value!r}（应为 {sorted(RULE_TYPES)}）")
        return normalized

    def config_payload(self) -> dict[str, Any]:
        """序列化为 ``rules.config_json`` 的载荷（不含 id / name 等独立列）。"""
        return {
            "match": self.match.model_dump(exclude_none=True) if self.match is not None else {},
            "group_by": list(self.group_by),
            "group_by_entity": list(self.group_by_entity),
            "link_keys": list(self.link_keys),
            "window_seconds": self.window_seconds,
            "threshold": self.threshold,
            "cooldown_seconds": self.cooldown_seconds,
            "precondition_rule_id": self.precondition_rule_id,
            "sequence_rules": [stage.model_dump() for stage in self.sequence_rules],
            "min_stages_matched": self.min_stages_matched,
            "summary_template": self.summary_template,
            "description": self.description,
            "remediation": list(self.remediation),
        }

    def to_orm(self) -> RuleORM:
        """转换为 ``rules`` 表的 ORM 行（YAML 默认参数不被库内覆盖时的版本）。"""
        return RuleORM(
            rule_id=self.id,
            name=self.name,
            platform=self.platform,
            risk_domain=self.risk_domain,
            severity=self.severity,
            rule_type=self.type,
            stage=self.stage,
            enabled=self.enabled,
            config_json=self.config_payload(),
            description=self.description,
        )

    def stage_names(self) -> list[str]:
        """关联规则声明的阶段名（按声明顺序）。"""
        return [stage.stage_name for stage in self.sequence_rules]

    def rule_ids_by_stage(self) -> dict[str, set[str]]:
        """``阶段名 → 规则 ID 集合`` 的映射（同一规则归属多个阶段时合并）。"""
        mapping: dict[str, set[str]] = {}
        for stage in self.sequence_rules:
            mapping.setdefault(stage.stage_name, set()).update(stage.rule_ids)
        return mapping


def load_rules_from_dir(rules_dir: Path | str) -> list[RuleDefinition]:
    """按文件名排序加载目录下全部 ``*.yaml`` 规则，并校验 ID 唯一性。

    Raises:
        FileNotFoundError: 目录不存在。
        ValueError: YAML 结构非法、规则字段缺失或规则 ID 跨文件重复。
    """
    directory = Path(rules_dir)
    if not directory.is_dir():
        raise FileNotFoundError(f"规则目录不存在: {directory}")

    definitions: list[RuleDefinition] = []
    origins: dict[str, str] = {}
    for path in sorted(directory.glob("*.yaml"), key=lambda item: item.name):
        payload = yaml.safe_load(path.read_text(encoding="utf-8"))
        entries = payload.get("rules") if isinstance(payload, dict) else payload
        if entries is None:
            continue
        if not isinstance(entries, list):
            raise ValueError(f"{path.name} 顶层必须为 list 或含 rules: [...]，实际为 {type(entries)!r}")
        for entry in entries:
            if not isinstance(entry, dict):
                raise ValueError(f"{path.name} 中存在非映射结构的规则条目: {entry!r}")
            definition = RuleDefinition.model_validate(entry)
            previous = origins.get(definition.id)
            if previous is not None:
                raise ValueError(f"规则 ID 重复: {definition.id}（{previous} 与 {path.name}）")
            origins[definition.id] = path.name
            definitions.append(definition)
    return definitions


def apply_database_overrides(
    rules: Sequence[RuleDefinition],
    session: Session,
) -> list[RuleDefinition]:
    """用 ``rules`` 表内的用户改动覆盖 YAML 默认值（不写库）。

    覆盖字段：``enabled``、``severity``，以及 ``config_json`` 中显式存在的
    ``threshold`` / ``window_seconds`` / ``cooldown_seconds``。库内不存在的规则
    保持 YAML 原值（首次启动尚未同步时的合理降级）。
    """
    rows = {row.rule_id: row for row in session.scalars(select(RuleORM)).all()}
    resolved: list[RuleDefinition] = []
    for rule in rules:
        row = rows.get(rule.id)
        if row is None:
            resolved.append(rule.model_copy(deep=True))
            continue
        config = dict(row.config_json or {})
        overrides: dict[str, Any] = {
            "enabled": bool(row.enabled),
            "severity": row.severity or rule.severity,
        }
        for key in OVERRIDABLE_CONFIG_KEYS:
            value = config.get(key)
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                overrides[key] = int(value)
        resolved.append(rule.model_copy(update=overrides, deep=True))
    return resolved


def load_rules_with_overrides(rules_dir: Path | str, session: Session) -> list[RuleDefinition]:
    """加载 YAML 规则并立即套用库内用户覆盖（启动期加载入口）。"""
    return apply_database_overrides(load_rules_from_dir(rules_dir), session)


__all__ = [
    "CorrelationStageConfig",
    "OVERRIDABLE_CONFIG_KEYS",
    "RULE_TYPES",
    "RuleDefinition",
    "RuleMatchConfig",
    "apply_database_overrides",
    "load_rules_from_dir",
    "load_rules_with_overrides",
]
