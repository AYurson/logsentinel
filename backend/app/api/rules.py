"""检测规则路由：``GET /rules``（YAML + 库内覆写 + 命中统计）与 ``PATCH /rules/{rule_id}``。

出参口径：
* YAML 是规则的结构与默认值来源（``load_rules_from_dir``）；
* 库内 ``rules`` 行是**用户意志**（``apply_database_overrides`` 覆盖 ``enabled`` /
  ``severity`` 与 ``threshold`` / ``window_seconds`` / ``cooldown_seconds``）；
* ``hit_count`` 现算自 ``alerts`` 表的 ``group by rule_id``，反映真实命中量；
* ``updated_at`` 取库内行（规则未同步入库时为 ``null``）。

``RuleSchema.match`` 只暴露前端契约声明的 5 个键（``source_type`` / ``action`` /
``outcome`` / ``resource_target_glob`` / ``exclude_actor_process``），YAML 里的
正则 / 元数据 / 小时窗口等引擎内部条件不外泄，保持契约面稳定。
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import get_db
from app.engine.rule_loader import (
    RuleDefinition,
    RuleMatchConfig,
    apply_database_overrides,
    load_rules_from_dir,
)
from app.repositories.orm_models import AlertORM, RuleORM
from app.repositories.rule_repo import RuleRepository
from app.schemas.api import RuleMatchSchema, RuleSchema, RuleSequenceStageSchema, RuleUpdatePayload
from app.services.replay_service import resolve_backend_path

router = APIRouter(tags=["rules"])

#: 对外暴露的 ``match`` 键（与 frontend/src/types/api.ts 的 ``RuleMatch`` 对齐）。
_PUBLIC_MATCH_FIELDS: frozenset[str] = frozenset(
    {"source_type", "action", "outcome", "resource_target_glob", "exclude_actor_process"}
)

#: 可通过 PATCH 微调的运行期参数（写入 ``config_json``）。
_TUNABLE_CONFIG_KEYS: tuple[str, ...] = ("threshold", "window_seconds", "cooldown_seconds")


# ---------------------------------------------------------------------------
# 内部工具
# ---------------------------------------------------------------------------


def _rules_dir() -> Path:
    """按当前配置解析规则目录（兼容从仓库根或 ``backend/`` 启动）。"""
    return resolve_backend_path(get_settings().rules_dir)


def _match_schema(payload: dict[str, Any] | None) -> RuleMatchSchema:
    """裁剪并校验 ``match`` 段为契约 Schema。"""
    if not payload:
        return RuleMatchSchema()
    return RuleMatchSchema.model_validate(
        {key: value for key, value in payload.items() if key in _PUBLIC_MATCH_FIELDS}
    )


def _match_schema_of(match: RuleMatchConfig | None) -> RuleMatchSchema:
    """``RuleMatchConfig`` → 契约 Schema。"""
    if match is None:
        return RuleMatchSchema()
    return _match_schema(match.model_dump(exclude_none=True))


def _hit_counts(session: Session) -> dict[str, int]:
    """``rule_id → 告警命中数``（一次 group by）。"""
    rows = session.execute(
        select(AlertORM.rule_id, func.count())
        .where(AlertORM.rule_id.is_not(None))
        .group_by(AlertORM.rule_id)
    ).all()
    return {str(rule_id): int(count) for rule_id, count in rows}


def _sequence_schemas(
    definition: RuleDefinition,
) -> list[RuleSequenceStageSchema] | None:
    """关联规则的阶段序列（空列表归一为 ``None``，与前端可选字段一致）。"""
    stages = [
        RuleSequenceStageSchema(rule_ids=list(stage.rule_ids))
        for stage in definition.sequence_rules
    ]
    return stages or None


def _schema_from_definition(
    definition: RuleDefinition, orm: RuleORM | None, hit_count: int
) -> RuleSchema:
    """有效规则定义（YAML + 库内覆写）+ 库内行 → 契约 Schema。"""
    return RuleSchema(
        rule_id=definition.id,
        name=definition.name,
        platform=definition.platform,
        risk_domain=definition.risk_domain,
        severity=definition.severity,
        rule_type=definition.type,
        stage=definition.stage,
        enabled=definition.enabled,
        description=definition.description,
        remediation=list(definition.remediation),
        match=_match_schema_of(definition.match),
        group_by=list(definition.group_by) or None,
        window_seconds=definition.window_seconds,
        threshold=definition.threshold,
        cooldown_seconds=definition.cooldown_seconds,
        link_keys=list(definition.link_keys) or None,
        sequence_rules=_sequence_schemas(definition),
        min_stages_matched=definition.min_stages_matched,
        hit_count=hit_count,
        updated_at=orm.updated_at if orm is not None else None,
    )


def _schema_from_orm(orm: RuleORM, hit_count: int) -> RuleSchema:
    """仅存在于库内（YAML 已删除）的规则：从 ``config_json`` 还原契约 Schema。"""
    config = dict(orm.config_json or {})
    sequence = [
        RuleSequenceStageSchema(rule_ids=[str(item) for item in (stage.get("rule_ids") or [])])
        for stage in (config.get("sequence_rules") or [])
        if isinstance(stage, dict)
    ]
    return RuleSchema(
        rule_id=orm.rule_id,
        name=orm.name,
        platform=orm.platform,
        risk_domain=orm.risk_domain,
        severity=orm.severity,
        rule_type=orm.rule_type,
        stage=orm.stage,
        enabled=bool(orm.enabled),
        description=orm.description or str(config.get("description") or ""),
        remediation=[str(item) for item in (config.get("remediation") or [])],
        match=_match_schema(config.get("match") if isinstance(config.get("match"), dict) else None),
        group_by=[str(item) for item in (config.get("group_by") or [])] or None,
        window_seconds=config.get("window_seconds"),
        threshold=config.get("threshold"),
        cooldown_seconds=config.get("cooldown_seconds"),
        link_keys=[str(item) for item in (config.get("link_keys") or [])] or None,
        sequence_rules=sequence or None,
        min_stages_matched=config.get("min_stages_matched"),
        hit_count=hit_count,
        updated_at=orm.updated_at,
    )


def _schema_for_rule(session: Session, orm: RuleORM) -> RuleSchema:
    """按规则 ID 组装契约 Schema（优先 YAML 定义 + 库内覆写）。"""
    definitions = load_rules_from_dir(_rules_dir())
    definition = next((item for item in definitions if item.id == orm.rule_id), None)
    hit_count = _hit_counts(session).get(orm.rule_id, 0)
    if definition is None:
        return _schema_from_orm(orm, hit_count)
    effective = apply_database_overrides([definition], session)[0]
    return _schema_from_definition(effective, orm, hit_count)


# ---------------------------------------------------------------------------
# 路由
# ---------------------------------------------------------------------------


@router.get("/rules", response_model=list[RuleSchema])
def list_rules(session: Session = Depends(get_db)) -> list[RuleSchema]:
    """列出全部规则（YAML 定义 + 库内启停 / 调参 + 告警命中数）。"""
    definitions = load_rules_from_dir(_rules_dir())
    effective = apply_database_overrides(definitions, session)
    rows = {row.rule_id: row for row in session.scalars(select(RuleORM)).all()}
    hits = _hit_counts(session)

    return [
        _schema_from_definition(definition, rows.get(definition.id), hits.get(definition.id, 0))
        for definition in effective
    ]


@router.patch("/rules/{rule_id}", response_model=RuleSchema)
def update_rule(
    rule_id: str,
    payload: RuleUpdatePayload,
    session: Session = Depends(get_db),
) -> RuleSchema:
    """在线启停规则 / 调整等级与滑动窗口参数（不存在返 404）。"""
    config_patch: dict[str, Any] = {}
    for key in _TUNABLE_CONFIG_KEYS:
        value = getattr(payload, key)
        if value is not None:
            config_patch[key] = int(value)

    repo = RuleRepository(session)
    try:
        orm = repo.update_rule(
            rule_id,
            enabled=payload.enabled,
            severity=payload.severity,
            config_patch=config_patch or None,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    session.commit()
    return _schema_for_rule(session, orm)


__all__ = ["router"]
