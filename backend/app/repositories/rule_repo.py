"""规则仓储：YAML 规则与 ``rules`` 表的幂等同步，以及前端在线启停 / 调参。

``upsert_from_definitions`` 的核心语义是「YAML 是默认值，库内是用户意志」：

* 库内不存在的规则 → 按 YAML 新建；
* 库内已存在的规则 → 刷新 ``name`` / ``platform`` / ``risk_domain`` / ``rule_type`` /
  ``stage`` / ``description`` / ``config_json`` 的**结构部分**；
* ``preserve_user_overrides=True`` 时，保留库内 ``enabled`` / ``severity``，并把库内
  ``config_json`` 中已存在的 ``threshold`` / ``window_seconds`` / ``cooldown_seconds``
  写回新载荷——这样服务重启重新同步 YAML 不会抹掉前端调参结果。

JSON 列一律**整体赋值**（``rule.config_json = payload``），因为 SQLAlchemy 不追踪
JSON 容器内部的原地修改，原地 ``update()`` 不会产生 UPDATE 语句。
"""

from __future__ import annotations

from typing import Any, Iterable, Mapping

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.engine.rule_loader import OVERRIDABLE_CONFIG_KEYS, RuleDefinition
from app.repositories.orm_models import RuleORM


class RuleRepository:
    """``rules`` 的仓储实现。"""

    def __init__(self, session: Session) -> None:
        self._session = session

    def upsert_from_definitions(
        self,
        definitions: Iterable[RuleDefinition],
        preserve_user_overrides: bool = True,
    ) -> int:
        """把 YAML 规则幂等写入数据库，返回处理的规则条数。"""
        preserved = self._load_preserved_config() if preserve_user_overrides else {}
        count = 0
        for definition in definitions:
            payload = definition.config_payload()
            existing = self._session.get(RuleORM, definition.id)
            if existing is None:
                self._session.add(definition.to_orm())
                count += 1
                continue

            if preserve_user_overrides:
                for key, value in preserved.get(definition.id, {}).items():
                    payload[key] = value
            else:
                existing.enabled = definition.enabled
                existing.severity = definition.severity

            existing.name = definition.name
            existing.platform = definition.platform
            existing.risk_domain = definition.risk_domain
            existing.rule_type = definition.type
            existing.stage = definition.stage
            existing.description = definition.description
            existing.config_json = payload  # 整体赋值：JSON 列原地修改不被追踪
            count += 1

        self._session.flush()
        return count

    def get(self, rule_id: str) -> RuleORM | None:
        """按主键取规则；不存在返回 ``None``。"""
        return self._session.get(RuleORM, rule_id)

    def list_all(
        self,
        *,
        platform: str | None = None,
        enabled: bool | None = None,
    ) -> list[RuleORM]:
        """列全部规则（可按平台 / 启停状态过滤），按规则 ID 升序。"""
        stmt = select(RuleORM)
        if platform:
            stmt = stmt.where(RuleORM.platform == platform)
        if enabled is not None:
            stmt = stmt.where(RuleORM.enabled == enabled)
        stmt = stmt.order_by(RuleORM.rule_id)
        return list(self._session.scalars(stmt).all())

    def update_rule(
        self,
        rule_id: str,
        *,
        enabled: bool | None = None,
        severity: str | None = None,
        config_patch: Mapping[str, Any] | None = None,
    ) -> RuleORM:
        """更新规则启停 / 等级 / 运行参数（``config_patch`` 为浅合并补丁）。

        Raises:
            KeyError: 规则不存在。
        """
        rule = self._require(rule_id)
        if enabled is not None:
            rule.enabled = bool(enabled)
        if severity is not None:
            rule.severity = severity
        if config_patch:
            merged = dict(rule.config_json or {})
            merged.update(dict(config_patch))
            rule.config_json = merged  # 整体赋值，确保 JSON 列变更被持久化
        self._session.flush()
        return rule

    # ------------------------------------------------------------------ 内部工具

    def _load_preserved_config(self) -> dict[str, dict[str, Any]]:
        """读取库内可覆盖参数的现值（仅保留真实存在且类型合法的项）。"""
        preserved: dict[str, dict[str, Any]] = {}
        for rule_id, config in self._session.execute(
            select(RuleORM.rule_id, RuleORM.config_json)
        ).all():
            payload = dict(config or {})
            values: dict[str, Any] = {}
            for key in OVERRIDABLE_CONFIG_KEYS:
                value = payload.get(key)
                if isinstance(value, (int, float)) and not isinstance(value, bool):
                    values[key] = int(value)
            if values:
                preserved[rule_id] = values
        return preserved

    def _require(self, rule_id: str) -> RuleORM:
        rule = self._session.get(RuleORM, rule_id)
        if rule is None:
            raise KeyError(f"规则不存在: {rule_id!r}")
        return rule


__all__ = ["RuleRepository"]
