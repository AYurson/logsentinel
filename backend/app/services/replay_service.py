"""实时回放服务：按倍速把剧本日志注入管道，实时入库并经 SSE 广播。

回放机制
--------
1. 解析 ``datasets/scenarios/<scenario_id>/manifest.json``，建 ``replay`` 批次（running）；
2. 同步 YAML 规则入库，并用 ``load_rules_with_overrides`` 套用库内用户覆写（启停/调参）；
3. 解析三源日志（``auth.log`` / ``syslog`` / ``audit.log``），按 ``(timestamp, event_id)``
   升序排列；
4. ``speed == 0`` 立即全量走完（同步、无节流），随后广播 ``replay_progress`` /
   ``alert_created`` / ``incident_updated`` / ``replay_completed``；
5. ``speed in (1, 5, 20)`` 启动后台线程内的事件循环分块推进：每块间隔约
   ``0.35 / speed`` 秒，受 ``pause``（``threading.Event``）与 ``stop`` 标志控制，
   逐块入库并广播进度、新告警与攻击链更新；结束时标记批次 completed 并广播完成事件。

与 ``IngestionPipeline`` 的差异：回放需要**分批、实时**写库并广播，因此自行编排
「事件入库 → 规则评估 → 告警落库 → 攻击链关联」，但复用同一套仓储、规则引擎与关联引擎，
保证流式与批量产出完全一致。
"""

from __future__ import annotations

import asyncio
import json
import math
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import get_session_factory
from app.core.sse import SSEEventBus, event_bus as _global_event_bus
from app.domain.models import NormalizedEvent, utcnow
from app.engine.correlator import IncidentCorrelator
from app.engine.pipeline import SCENARIO_SOURCES
from app.engine.rule_engine import AlertCandidate, RuleEngine
from app.engine.rule_loader import RuleDefinition, load_rules_from_dir, load_rules_with_overrides
from app.parsers.base import ParseContext
from app.parsers.registry import ParserRegistry, create_default_registry
from app.repositories.alert_repo import AlertRepository
from app.repositories.batch_repo import BatchRepository
from app.repositories.event_repo import EventRepository
from app.repositories.incident_repo import IncidentRepository
from app.repositories.orm_models import AlertORM, IncidentORM
from app.repositories.rule_repo import RuleRepository

# backend/app/services/replay_service.py -> backend/
BACKEND_DIR = Path(__file__).resolve().parents[2]

#: 合法回放倍速（``0`` 为极速全量）。
ALLOWED_SPEEDS: tuple[int, ...] = (0, 1, 5, 20)

#: 分块数量目标（约 40 块，兼顾流畅演示与耗时）。
_TARGET_CHUNKS = 40

#: 每块基础间隔（秒），实际间隔 = ``_CHUNK_INTERVAL / speed``。
_CHUNK_INTERVAL = 0.35


def resolve_backend_path(raw_path: str) -> Path:
    """统一解析剧本 / 规则路径：相对路径优先按 cwd，若不存在则基于 ``BACKEND_DIR``。

    这样无论从仓库根目录还是 ``backend/`` 目录启动 uvicorn / pytest，都能正确定位
    ``rules/`` 与 ``datasets/scenarios/``。
    """
    path = Path(raw_path).expanduser()
    if path.is_absolute():
        return path.resolve()
    cwd_candidate = (Path.cwd() / path).resolve()
    if cwd_candidate.exists():
        return cwd_candidate
    return (BACKEND_DIR / path).resolve()


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if isinstance(value, datetime) else None


def _build_alert_orm(candidate: AlertCandidate, batch_id: str) -> AlertORM:
    """告警候选 → ORM 行（字符串列按 ORM 定义截断，避免超长写入）。"""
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


@dataclass
class _ReplayState:
    """单个回放会话的可变状态（后台线程与请求线程共享，字段级并发由 GIL 保护）。"""

    session_id: str
    batch_id: str
    scenario_id: str
    speed: int
    total_lines: int
    started_at: datetime
    updated_at: datetime
    status: str = "running"
    processed_lines: int = 0
    total_alerts: int = 0
    stop_flag: bool = False
    error: str | None = None
    engine: RuleEngine | None = None
    alerts: list[AlertCandidate] = field(default_factory=list)
    #: incident_id → (rule_id, frozenset(alert_ids))，用于增量复用（避免重复创建）。
    incident_sets: dict[str, tuple[str, frozenset[str]]] = field(default_factory=dict)
    pause_event: threading.Event = field(default_factory=threading.Event)
    thread: threading.Thread | None = None


class ReplayService:
    """剧本发现、启动与暂停 / 恢复 / 停止的编排服务。"""

    def __init__(
        self,
        session_factory=None,
        registry: ParserRegistry | None = None,
        rules_dir: str | None = None,
        datasets_dir: str | None = None,
        event_bus: SSEEventBus | None = None,
    ) -> None:
        self._session_factory = session_factory or get_session_factory()
        self._registry = registry or create_default_registry()
        settings = get_settings()
        self._rules_dir = resolve_backend_path(rules_dir or settings.rules_dir)
        self._datasets_dir = resolve_backend_path(datasets_dir or settings.datasets_dir)
        self._event_bus = event_bus or _global_event_bus
        self._sessions: dict[str, _ReplayState] = {}
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ 剧本发现

    def list_scenarios(self) -> list[dict[str, Any]]:
        """扫描 ``datasets_dir`` 下含 ``manifest.json`` 的剧本目录，按 ``scenario_id`` 升序。"""
        result: list[dict[str, Any]] = []
        if not self._datasets_dir.is_dir():
            return result
        for child in sorted(self._datasets_dir.iterdir(), key=lambda item: item.name):
            if not child.is_dir():
                continue
            manifest_path = child / "manifest.json"
            if not manifest_path.is_file():
                continue
            try:
                data = json.loads(manifest_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if not isinstance(data, dict):
                continue
            data.setdefault("scenario_id", child.name)
            data["platform"] = "linux"
            data["is_baseline"] = int(data.get("expected_incidents", 0) or 0) == 0
            result.append(data)
        result.sort(key=lambda item: item.get("scenario_id", ""))
        return result

    # ------------------------------------------------------------------ 生命周期

    def start_replay(self, scenario_id: str, speed: int = 5) -> dict[str, Any]:
        """启动一次回放，返回 ``ReplaySession`` 字典。

        Raises:
            ValueError: ``speed`` 非法。
            LookupError: 剧本不存在或缺少 manifest。
        """
        if speed not in ALLOWED_SPEEDS:
            raise ValueError(f"不支持的倍速: {speed!r}（应为 {list(ALLOWED_SPEEDS)}）")

        scenario_dir = self._datasets_dir / scenario_id
        manifest_path = scenario_dir / "manifest.json"
        if not manifest_path.is_file():
            raise LookupError(f"剧本不存在: {scenario_id!r}")

        manifest = json.loads(manifest_path.read_text(encoding="utf-8")) or {}
        title = str(manifest.get("title") or scenario_id)
        platform = str(manifest.get("platform") or "linux")

        # ① 建批次 + 规则同步 + 应用库内覆写 + 解析剧本（同步完成，返回前得知总事件数）
        setup = self._session_factory()
        try:
            definitions = load_rules_from_dir(self._rules_dir)
            RuleRepository(setup).upsert_from_definitions(definitions, preserve_user_overrides=True)
            setup.commit()
            effective_rules = load_rules_with_overrides(self._rules_dir, setup)
            batch = BatchRepository(setup).create(
                name=title, mode="replay", platform=platform, status="running"
            )
            setup.commit()
            batch_id = batch.batch_id
            events = self._parse_scenario(scenario_dir, batch_id)
        finally:
            setup.close()

        state = _ReplayState(
            session_id=f"rps_{uuid4().hex}",
            batch_id=batch_id,
            scenario_id=scenario_id,
            speed=speed,
            total_lines=len(events),
            started_at=utcnow(),
            updated_at=utcnow(),
        )
        state.engine = RuleEngine(effective_rules)
        state.pause_event.set()  # 初始为运行态

        with self._lock:
            self._sessions[state.session_id] = state

        if speed == 0:
            self._consume_sync(state, events, effective_rules)
        else:
            self._launch_async(state, events, effective_rules)
        return self._session_dict(state)

    def get_session(self, session_id: str) -> dict[str, Any] | None:
        """返回会话状态字典；未知会话返回 ``None``。"""
        state = self._get_state(session_id)
        return self._session_dict(state) if state is not None else None

    def pause(self, session_id: str) -> dict[str, Any] | None:
        """暂停回放；未知会话返回 ``None``。"""
        state = self._get_state(session_id)
        if state is None:
            return None
        if state.status == "running":
            state.pause_event.clear()
            state.status = "paused"
            state.updated_at = utcnow()
        return self._session_dict(state)

    def resume(self, session_id: str) -> dict[str, Any] | None:
        """恢复回放；未知会话返回 ``None``。"""
        state = self._get_state(session_id)
        if state is None:
            return None
        if state.status == "paused":
            state.status = "running"
            state.updated_at = utcnow()
            state.pause_event.set()
        return self._session_dict(state)

    def stop(self, session_id: str) -> dict[str, Any] | None:
        """停止回放（异步会话在下一块边界安全退出）；未知会话返回 ``None``。"""
        state = self._get_state(session_id)
        if state is None:
            return None
        if state.status in {"running", "paused"}:
            state.stop_flag = True
            state.pause_event.set()  # 解除挂起，让循环观察 stop 标志
        return self._session_dict(state)

    def stop_all(self, timeout: float = 2.0) -> int:
        """先唤醒并通知全部活动会话，再共享同一个等待期限。"""
        deadline = time.monotonic() + timeout
        with self._lock:
            active = [
                state for state in self._sessions.values()
                if state.status in {"running", "paused"}
            ]
            for state in active:
                state.stop_flag = True
                state.pause_event.set()

        for state in active:
            thread = state.thread
            if thread and thread.is_alive() and thread is not threading.current_thread():
                thread.join(max(0.0, deadline - time.monotonic()))
        return len(active)

    # ------------------------------------------------------------------ 会话状态

    def _get_state(self, session_id: str) -> _ReplayState | None:
        with self._lock:
            return self._sessions.get(session_id)

    def _session_dict(self, state: _ReplayState) -> dict[str, Any]:
        return {
            "session_id": state.session_id,
            "batch_id": state.batch_id,
            "scenario_id": state.scenario_id,
            "speed": state.speed,
            "status": state.status,
            "total_lines": state.total_lines,
            "processed_lines": state.processed_lines,
            "started_at": _iso(state.started_at),
            "updated_at": _iso(state.updated_at),
        }

    # ------------------------------------------------------------------ 剧本解析

    def _parse_scenario(self, scenario_dir: Path, batch_id: str) -> list[NormalizedEvent]:
        """解析三源日志并按 ``(timestamp, event_id)`` 升序返回事件列表。"""
        context = ParseContext(batch_id=batch_id, default_host="ubuntu-soc", default_year=2026)
        events: list[NormalizedEvent] = []
        for filename, source_type in SCENARIO_SOURCES:
            path = scenario_dir / filename
            if not path.is_file():
                continue
            lines = path.read_text(encoding="utf-8").splitlines()
            if not lines:
                continue
            try:
                parser = self._registry.get(source_type)
            except KeyError:
                continue
            events.extend(parser.parse_lines(lines, context))
        events.sort(key=lambda event: (event.timestamp, event.event_id))
        return events

    # ------------------------------------------------------------------ 同步（speed=0）

    def _consume_sync(
        self, state: _ReplayState, events: list[NormalizedEvent], rules: list[RuleDefinition]
    ) -> None:
        session = self._session_factory()
        alert_payloads: list[dict[str, Any]] = []
        incident_payloads: list[dict[str, Any]] = []
        try:
            created = self._process_events(session, state, events)
            incident_payloads = self._reconcile_incidents(session, state, rules)
            batch_repo = BatchRepository(session)
            batch_repo.update_stats(
                state.batch_id, total_events=len(events), total_alerts=len(state.alerts)
            )
            batch_repo.mark_completed(state.batch_id, status="completed")
            session.commit()
            alert_payloads = [self._alert_payload(orm) for orm in created]
        finally:
            session.close()

        state.processed_lines = len(events)
        state.total_alerts = len(state.alerts)
        state.status = "completed"
        state.updated_at = utcnow()

        for payload in alert_payloads:
            self._event_bus.publish_sync("alert_created", payload)
        for payload in incident_payloads:
            self._event_bus.publish_sync("incident_updated", payload)
        self._broadcast_progress(state)
        self._broadcast_completed(state)

    # ------------------------------------------------------------------ 异步（speed>0）

    def _launch_async(
        self, state: _ReplayState, events: list[NormalizedEvent], rules: list[RuleDefinition]
    ) -> None:
        def runner() -> None:
            try:
                asyncio.run(self._run_async(state, events, rules))
            except Exception as exc:  # noqa: BLE001 - 后台崩溃需落状态而非静默
                state.error = f"{type(exc).__name__}: {exc}"
                state.status = "failed"
                state.updated_at = utcnow()

        thread = threading.Thread(
            target=runner, name=f"replay-{state.session_id}", daemon=True
        )
        state.thread = thread
        thread.start()

    async def _run_async(
        self, state: _ReplayState, events: list[NormalizedEvent], rules: list[RuleDefinition]
    ) -> None:
        total = len(events)
        chunk_size = max(1, math.ceil(total / _TARGET_CHUNKS)) if total else 1
        interval = _CHUNK_INTERVAL / max(1, state.speed)
        index = 0

        while index < total:
            if state.stop_flag:
                self._finish(state, rules, status="stopped")
                return
            if not state.pause_event.is_set():
                await asyncio.sleep(0.05)
                continue

            chunk = events[index : index + chunk_size]
            session = self._session_factory()
            created: list[AlertORM] = []
            incident_payloads: list[dict[str, Any]] = []
            try:
                created = self._process_events(session, state, chunk)
                incident_payloads = self._reconcile_incidents(session, state, rules)
                session.commit()
                alert_payloads = [self._alert_payload(orm) for orm in created]
            except Exception as exc:  # noqa: BLE001 - 失败须标记会话并停止推进
                session.rollback()
                state.error = f"{type(exc).__name__}: {exc}"
                self._finish(state, rules, status="failed")
                return
            finally:
                session.close()

            index += len(chunk)
            state.processed_lines = index
            state.total_alerts = len(state.alerts)
            state.updated_at = utcnow()

            for payload in alert_payloads:
                self._event_bus.publish_sync("alert_created", payload)
            for payload in incident_payloads:
                self._event_bus.publish_sync("incident_updated", payload)
            self._broadcast_progress(state)
            await asyncio.sleep(interval)

        self._finish(state, rules, status="completed")

    # ------------------------------------------------------------------ 公共处理

    def _process_events(
        self, session: Session, state: _ReplayState, events: list[NormalizedEvent]
    ) -> list[AlertORM]:
        """写入一批事件、逐条评估产出告警并落库，返回新建告警行。"""
        if not events:
            return []
        event_repo = EventRepository(session)
        alert_repo = AlertRepository(session)
        assert state.engine is not None
        event_repo.bulk_create(events)

        created: list[AlertORM] = []
        for event in events:
            for candidate in state.engine.evaluate_event(event):
                orm = _build_alert_orm(candidate, state.batch_id)
                alert_repo.create_with_events(orm, candidate.event_ids)
                state.alerts.append(candidate)
                created.append(orm)
        session.flush()
        return created

    def _reconcile_incidents(
        self, session: Session, state: _ReplayState, rules: list[RuleDefinition]
    ) -> list[dict[str, Any]]:
        """对累计告警做增量关联，复用既有 Incident（避免重复创建），返回广播载荷。"""
        correlator = IncidentCorrelator(rules)
        candidates = correlator.correlate(state.alerts)
        incident_repo = IncidentRepository(session)
        alert_repo = AlertRepository(session)
        payloads: list[dict[str, Any]] = []

        for candidate in candidates:
            candidate_set = frozenset(candidate.alert_ids)
            matched_id: str | None = None
            for incident_id, (rule_id, previous) in state.incident_sets.items():
                if rule_id == candidate.rule_id and previous <= candidate_set:
                    matched_id = incident_id
                    break

            if matched_id is None:
                orm = incident_repo.create(candidate, state.batch_id)
                matched_id = orm.incident_id
            else:
                orm = incident_repo.get(matched_id)
                if orm is None:  # 理论不可达；防御性重建
                    orm = incident_repo.create(candidate, state.batch_id)
                    matched_id = orm.incident_id
                else:
                    orm.title = (candidate.title or "")[:512]
                    orm.risk_domain = candidate.risk_domain
                    orm.severity = candidate.severity
                    orm.host = candidate.host
                    orm.stages_json = list(candidate.stages)
                    orm.summary = candidate.summary
                    orm.first_seen = candidate.first_seen
                    orm.last_seen = candidate.last_seen

            alert_repo.link_to_incident(candidate.alert_ids, matched_id)
            state.incident_sets[matched_id] = (candidate.rule_id, candidate_set)
            session.flush()
            payloads.append(self._incident_payload(session, orm))
        return payloads

    def _finish(
        self, state: _ReplayState, rules: list[RuleDefinition], *, status: str
    ) -> None:
        """收尾：标记批次最终状态并广播 ``replay_completed``。"""
        session = self._session_factory()
        try:
            batch_repo = BatchRepository(session)
            batch_repo.update_stats(
                state.batch_id,
                total_events=state.processed_lines,
                total_alerts=len(state.alerts),
            )
            batch_repo.mark_completed(
                state.batch_id, status="completed" if status == "completed" else status
            )
            session.commit()
        finally:
            session.close()

        state.status = status
        state.updated_at = utcnow()
        self._broadcast_progress(state)
        self._broadcast_completed(state)

    # ------------------------------------------------------------------ 广播载荷

    def _broadcast_progress(self, state: _ReplayState) -> None:
        self._event_bus.publish_sync(
            "replay_progress",
            {
                "session_id": state.session_id,
                "batch_id": state.batch_id,
                "processed_lines": state.processed_lines,
                "total_lines": state.total_lines,
                "total_events": state.processed_lines,
                "total_alerts": state.total_alerts,
            },
        )

    def _broadcast_completed(self, state: _ReplayState) -> None:
        self._event_bus.publish_sync(
            "replay_completed",
            {
                "session_id": state.session_id,
                "batch_id": state.batch_id,
                "total_events": state.processed_lines,
                "total_alerts": state.total_alerts,
                "total_incidents": len(state.incident_sets),
                "completed_at": _iso(state.updated_at),
            },
        )

    @staticmethod
    def _alert_payload(orm: AlertORM) -> dict[str, Any]:
        return {
            "alert_id": orm.alert_id,
            "batch_id": orm.batch_id,
            "rule_id": orm.rule_id,
            "incident_id": orm.incident_id,
            "title": orm.title,
            "risk_domain": orm.risk_domain,
            "severity": orm.severity,
            "stage": orm.stage,
            "status": orm.status,
            "host": orm.host,
            "actor_summary": orm.actor_summary,
            "target_summary": orm.target_summary,
            "first_seen": _iso(orm.first_seen),
            "last_seen": _iso(orm.last_seen),
            "event_count": int(orm.event_count or 0),
            "detail": dict(orm.detail_json or {}),
        }

    @staticmethod
    def _incident_payload(session: Session, orm: IncidentORM) -> dict[str, Any]:
        alerts = AlertRepository(session).list_by_incident(orm.incident_id)
        rule_ids = sorted({alert.rule_id for alert in alerts if alert.rule_id})
        return {
            "incident_id": orm.incident_id,
            "batch_id": orm.batch_id,
            "title": orm.title,
            "risk_domain": orm.risk_domain,
            "severity": orm.severity,
            "status": orm.status,
            "host": orm.host,
            "stages": list(orm.stages_json or []),
            "summary": orm.summary,
            "alert_count": len(alerts),
            "rule_ids": rule_ids,
            "analysis_source": orm.analysis_source,
            "analysis_markdown": orm.analysis_markdown,
            "first_seen": _iso(orm.first_seen),
            "last_seen": _iso(orm.last_seen),
            "updated_at": _iso(orm.updated_at),
        }


# ---------------------------------------------------------------------- 全局单例

_service_lock = threading.Lock()
_replay_service: ReplayService | None = None


def create_replay_service(**kwargs: Any) -> ReplayService:
    """构造一个独立的回放服务（供测试 / 多实例场景使用）。"""
    return ReplayService(**kwargs)


def get_replay_service() -> ReplayService:
    """返回进程级惰性单例（API 路由默认使用）。"""
    global _replay_service
    if _replay_service is None:
        with _service_lock:
            if _replay_service is None:
                _replay_service = ReplayService()
    return _replay_service


__all__ = [
    "ALLOWED_SPEEDS",
    "ReplayService",
    "create_replay_service",
    "get_replay_service",
    "resolve_backend_path",
]
