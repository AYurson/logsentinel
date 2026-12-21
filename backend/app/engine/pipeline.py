"""日志接入管道：解析 → 归一化 → 规则引擎 → 跨源关联 → 持久化。

管道把一次「日志上传」或一次「剧本回放」编排成确定性的写入序列：

1. ``sync_rules_to_db()``：先把 YAML 规则幂等写入 ``rules`` 表并提交——``alerts.rule_id``
   有外键约束，规则行不存在时告警插不进去（SQLite ``PRAGMA foreign_keys=ON``）；
2. 建批次并提交，拿到 ``batch_id``；
3. 逐源解析（显式 ``source_type`` 优先，缺省走 ``detect_and_get`` 置信度识别）；
4. 按 ``(timestamp, event_id)`` 升序合并——保证离线批量上传与实时回放产出一致结果；
5. ``bulk_create`` 事件，``RuleEngine.evaluate_batch`` 产告警；
6. 每条告警连同证据事件 ID 落库；
7. ``IncidentCorrelator.correlate`` 产攻击链，落库后回填 ``alerts.incident_id``；
8. 回填批次统计、标记完成，统一 commit。

任一步失败都不会 commit，批次不会留下半成品（前置的规则同步与批次创建除外，
它们是幂等 / 可识别的空批次）。
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Sequence

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.domain.models import NormalizedEvent
from app.engine.correlator import IncidentCandidate, IncidentCorrelator
from app.engine.rule_engine import AlertCandidate, RuleEngine
from app.engine.rule_loader import RuleDefinition
from app.parsers.base import ParseContext
from app.parsers.registry import ParserRegistry
from app.repositories.alert_repo import AlertRepository
from app.repositories.batch_repo import BatchRepository
from app.repositories.event_repo import EventRepository
from app.repositories.incident_repo import IncidentRepository
from app.repositories.orm_models import AlertORM, NormalizedEventORM
from app.repositories.rule_repo import RuleRepository

#: 剧本目录内「文件名 → 解析器 source_type」的固定映射。
SCENARIO_SOURCES: tuple[tuple[str, str], ...] = (
    ("auth.log", "auth"),
    ("syslog", "syslog"),
    ("audit.log", "auditd"),
)


class PipelineResult(BaseModel):
    """一次管道执行的统计结果。"""

    model_config = ConfigDict(extra="ignore")

    batch_id: str
    events_ingested: int = 0
    alerts_created: int = 0
    incidents_created: int = 0
    triggered_rule_ids: list[str] = Field(default_factory=list)


class IngestionPipeline:
    """接入管道编排器：组合解析器注册表、规则引擎、关联引擎与仓储。"""

    def __init__(
        self,
        session: Session,
        registry: ParserRegistry,
        rules: Sequence[RuleDefinition],
    ) -> None:
        self._session = session
        self._registry = registry
        self._rules: list[RuleDefinition] = list(rules)
        self._batch_repo = BatchRepository(session)
        self._event_repo = EventRepository(session)
        self._alert_repo = AlertRepository(session)
        self._incident_repo = IncidentRepository(session)
        self._rule_repo = RuleRepository(session)

    @property
    def rules(self) -> list[RuleDefinition]:
        """当前管道使用的规则定义（YAML + 可能的库内覆盖）。"""
        return list(self._rules)

    def sync_rules_to_db(self) -> int:
        """把规则幂等写入 ``rules`` 表并提交，返回处理条数。"""
        synced = self._rule_repo.upsert_from_definitions(
            self._rules, preserve_user_overrides=True
        )
        self._session.commit()
        return synced

    def ingest_sources(
        self,
        batch_name: str,
        sources: Sequence[tuple[str | None, Sequence[str]]],
        mode: str = "upload",
        platform: str = "linux",
        default_host: str = "ubuntu-soc",
        default_year: int = 2026,
        target_batch_id: str | None = None,
        fingerprints: Sequence[dict[str, Any]] = (),
    ) -> PipelineResult:
        """解析并接入多源日志，完成「事件 → 告警 → 攻击链」全链路写入。

        Args:
            batch_name: 批次显示名（通常是剧本标题或上传文件名）。
            sources: ``[(source_type 提示或 None, 原始行列表), ...]``。
            mode: ``upload`` / ``push`` / ``replay``。
            target_batch_id: 指定时只分析本次新增事件，批次统计按全量回填。
            fingerprints: 与事件一并提交的来源指纹。
            platform: 批次平台标识（``linux`` / ``android``）。
            default_host: 日志行缺主机名时的兜底主机。
            default_year: RFC3164 时间戳缺年份时的补全年份。
        """
        batch = self._batch_repo.get(target_batch_id) if target_batch_id else None
        if target_batch_id and batch is None:
            raise KeyError(f"批次不存在: {target_batch_id}")

        self.sync_rules_to_db()
        if batch is None:
            batch = self._batch_repo.create(name=batch_name, mode=mode, platform=platform)
            self._session.commit()

        context = ParseContext(
            batch_id=batch.batch_id,
            default_host=default_host,
            default_year=default_year,
        )

        # ③④ 解析全部源，按事件时间升序合并
        parsed: list[NormalizedEvent] = []
        for source_hint, lines in sources:
            rows = list(lines)
            if not rows:
                continue
            parser = self._resolve_parser(source_hint, rows)
            if parser is None:
                continue
            parsed.extend(parser.parse_lines(rows, context))
        events = sorted(parsed, key=lambda event: (event.timestamp, event.event_id))

        # ⑤ 事件入库 + 规则评估
        if events:
            self._event_repo.bulk_create(events)
        engine = RuleEngine(self._rules)
        alerts: list[AlertCandidate] = engine.evaluate_batch(events)

        # ⑥ 告警与证据事件关联落库
        for candidate in alerts:
            self._alert_repo.create_with_events(
                self._build_alert_orm(candidate, batch.batch_id), candidate.event_ids
            )

        # ⑦ 攻击链关联 + 告警归属回填
        correlator = IncidentCorrelator(self._rules)
        incidents: list[IncidentCandidate] = correlator.correlate(alerts)
        for incident in incidents:
            orm = self._incident_repo.create(incident, batch.batch_id)
            self._alert_repo.link_to_incident(incident.alert_ids, orm.incident_id)

        # ⑧ 批次统计收尾
        self._batch_repo.add_source_fingerprints(batch.batch_id, fingerprints)
        total_events, total_alerts = len(events), len(alerts)
        if target_batch_id:
            self._session.flush()
            total_events = self._session.scalar(
                select(func.count()).where(NormalizedEventORM.batch_id == batch.batch_id)
            )
            total_alerts = self._session.scalar(
                select(func.count()).where(AlertORM.batch_id == batch.batch_id)
            )
        self._batch_repo.update_stats(
            batch.batch_id, total_events=total_events, total_alerts=total_alerts
        )
        self._batch_repo.mark_completed(batch.batch_id)
        self._session.commit()

        return PipelineResult(
            batch_id=batch.batch_id,
            events_ingested=len(events),
            alerts_created=len(alerts),
            incidents_created=len(incidents),
            triggered_rule_ids=sorted({alert.rule_id for alert in alerts}),
        )

    def ingest_scenario_dir(
        self, scenario_dir: Path | str, mode: str = "replay"
    ) -> PipelineResult:
        """接入一个剧本目录（``manifest.json`` + ``auth.log`` / ``syslog`` / ``audit.log``）。"""
        directory = Path(scenario_dir)
        if not directory.is_dir():
            raise FileNotFoundError(f"剧本目录不存在: {directory}")

        manifest: dict[str, Any] = {}
        manifest_path = directory / "manifest.json"
        if manifest_path.is_file():
            loaded = json.loads(manifest_path.read_text(encoding="utf-8")) or {}
            if isinstance(loaded, dict):
                manifest = loaded

        batch_name = str(
            manifest.get("title") or manifest.get("scenario_id") or directory.name
        )
        platform = str(manifest.get("platform") or "linux")

        sources: list[tuple[str | None, list[str]]] = []
        for filename, source_type in SCENARIO_SOURCES:
            path = directory / filename
            if path.is_file():
                sources.append((source_type, path.read_text(encoding="utf-8").splitlines()))

        return self.ingest_sources(
            batch_name,
            sources,
            mode=mode,
            platform=platform,
        )

    # ------------------------------------------------------------------ 内部工具

    def _resolve_parser(self, source_hint: str | None, lines: Sequence[str]):
        """按显式提示取解析器；提示缺失或未注册时退回置信度自动识别。"""
        if source_hint:
            try:
                return self._registry.get(source_hint)
            except KeyError:
                pass
        try:
            return self._registry.detect_and_get(list(lines))
        except ValueError:
            return None

    @staticmethod
    def _build_alert_orm(candidate: AlertCandidate, batch_id: str) -> AlertORM:
        """告警候选 → ORM 行（字符串列按 ORM 定义长度截断，避免超长写入）。"""
        return AlertORM(
            alert_id=candidate.alert_id,
            batch_id=batch_id,
            rule_id=candidate.rule_id,
            title=(candidate.title or "")[:512],
            risk_domain=candidate.risk_domain,
            severity=candidate.severity,
            stage=candidate.stage,
            status="open",
            host=candidate.host,
            actor_summary=(candidate.actor_summary or "")[:512] or None,
            target_summary=(candidate.target_summary or "")[:512] or None,
            first_seen=candidate.first_seen,
            last_seen=candidate.last_seen,
            event_count=max(1, len(candidate.event_ids)),
            detail_json=dict(candidate.detail or {}),
        )


__all__ = ["IngestionPipeline", "PipelineResult", "SCENARIO_SOURCES"]
