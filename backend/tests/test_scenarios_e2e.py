"""二期端到端场景测试：临时 SQLite WAL 库 + IngestionPipeline 跑通三套剧本包。

断言口径：
* 命中规则集与 manifest 预期完全一致（恰好等于，不多不少）；
* 攻击链 Incident 的数量、规则身份（CORR-001 / CORR-002）与 severity；
* alerts.incident_id 归属与 alert_events 证据链完整；
* 正常基线场景零告警、零攻击链（硬门禁）；
* 流式（分块 evaluate_event）与批量（evaluate_batch）产出完全一致。
"""

from __future__ import annotations

from pathlib import Path

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.database import create_db_engine, init_db
from app.engine.pipeline import SCENARIO_SOURCES, IngestionPipeline
from app.engine.rule_engine import AlertCandidate, RuleEngine
from app.engine.rule_loader import load_rules_from_dir
from app.parsers.registry import create_default_registry
from app.repositories.alert_repo import AlertRepository
from app.repositories.event_repo import to_domain_event
from app.repositories.orm_models import (
    AlertEventORM,
    AlertORM,
    IncidentORM,
    NormalizedEventORM,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
RULES_DIR = REPO_ROOT / "backend" / "rules"
SCENARIOS_DIR = REPO_ROOT / "datasets" / "scenarios"

INTRUSION_RULES = {"SEC-001", "SEC-002", "SEC-003", "PRIV-001", "PRIV-002", "PRIV-004"}
STEALTH_RULES = {"SEC-005", "PRIV-001", "PRIV-003", "PRIV-005"}


@pytest.fixture(scope="module")
def rules():
    return load_rules_from_dir(RULES_DIR)


@pytest.fixture
def pipeline(tmp_path: Path, rules):
    """每测试独立的临时 SQLite WAL 库与接入管道。"""
    engine = create_db_engine(f"sqlite:///{tmp_path / 'e2e.db'}")
    init_db(engine)
    with Session(engine) as session:
        yield IngestionPipeline(session, create_default_registry(), rules)
    engine.dispose()


def _scenario(name: str) -> Path:
    path = SCENARIOS_DIR / name
    if not path.is_dir():
        pytest.skip(f"场景包不存在: {path}")
    return path


def _alert_signature(alerts) -> list[tuple]:
    return [
        (
            alert.rule_id,
            alert.first_seen,
            alert.last_seen,
            tuple(alert.event_ids),
        )
        for alert in alerts
    ]


# ---------------------------------------------------------------------------
# 1. scenario_intrusion_privacy：入侵 + 隐私全链路
# ---------------------------------------------------------------------------


def test_intrusion_scenario_end_to_end(pipeline: IngestionPipeline) -> None:
    result = pipeline.ingest_scenario_dir(_scenario("scenario_intrusion_privacy"))
    session = pipeline._session

    # 事件入库
    assert result.events_ingested > 0
    stored_events = session.execute(
        select(func.count()).select_from(NormalizedEventORM).where(
            NormalizedEventORM.batch_id == result.batch_id
        )
    ).scalar_one()
    assert stored_events == result.events_ingested

    # 命中规则集恰好等于预期
    assert set(result.triggered_rule_ids) == INTRUSION_RULES
    assert result.alerts_created == len(result.triggered_rule_ids)  # 每规则各 1 条告警

    # 恰好 1 条 Critical CORR-001 攻击链
    incidents = session.scalars(
        select(IncidentORM).where(IncidentORM.batch_id == result.batch_id)
    ).all()
    assert len(incidents) == 1
    incident = incidents[0]
    corr001 = next(rule for rule in pipeline.rules if rule.id == "CORR-001")
    assert incident.title == corr001.name
    assert incident.severity == "critical"
    assert set(incident.stages_json) == {
        "initial_access",
        "privilege_escalation",
        "privacy_collection",
    }

    # alerts.incident_id 归属：全部 6 条告警挂到同一条攻击链
    batch_alerts = session.scalars(
        select(AlertORM).where(AlertORM.batch_id == result.batch_id)
    ).all()
    assert len(batch_alerts) == result.alerts_created
    assert {alert.incident_id for alert in batch_alerts} == {incident.incident_id}

    # 证据链：每条告警的 alert_events 与库内事件一一对应且同批次
    alert_repo = AlertRepository(session)
    for alert in batch_alerts:
        evidence = alert_repo.get_evidence_events(alert.alert_id)
        assert len(evidence) == alert.event_count >= 1
        assert {event.event_id for event in evidence} <= {
            event_id
            for (event_id,) in session.execute(
                select(AlertEventORM.event_id).where(AlertEventORM.alert_id == alert.alert_id)
            ).all()
        }
        assert all(event.batch_id == result.batch_id for event in evidence)


# ---------------------------------------------------------------------------
# 2. scenario_stealth_privacy：驻留 + 静默采集链
# ---------------------------------------------------------------------------


def test_stealth_scenario_end_to_end(pipeline: IngestionPipeline) -> None:
    result = pipeline.ingest_scenario_dir(_scenario("scenario_stealth_privacy"))
    session = pipeline._session

    assert set(result.triggered_rule_ids) == STEALTH_RULES

    incidents = session.scalars(
        select(IncidentORM).where(IncidentORM.batch_id == result.batch_id)
    ).all()
    assert len(incidents) == 1
    incident = incidents[0]
    corr002 = next(rule for rule in pipeline.rules if rule.id == "CORR-002")
    assert incident.title == corr002.name
    assert incident.severity == "critical"
    assert set(incident.stages_json) == {"persistence", "privacy_collection"}

    linked = session.execute(
        select(func.count()).select_from(AlertORM).where(
            AlertORM.incident_id == incident.incident_id
        )
    ).scalar_one()
    assert linked == result.alerts_created


# ---------------------------------------------------------------------------
# 3. scenario_normal_baseline：零误报硬门禁
# ---------------------------------------------------------------------------


def test_normal_baseline_has_zero_false_positives(pipeline: IngestionPipeline) -> None:
    result = pipeline.ingest_scenario_dir(_scenario("scenario_normal_baseline"))
    session = pipeline._session

    assert result.events_ingested > 0  # 日志确实被解析入库，而不是空跑
    assert result.alerts_created == 0
    assert result.incidents_created == 0
    assert result.triggered_rule_ids == []

    alert_rows = session.execute(select(func.count()).select_from(AlertORM)).scalar_one()
    incident_rows = session.execute(select(func.count()).select_from(IncidentORM)).scalar_one()
    assert alert_rows == 0
    assert incident_rows == 0


# ---------------------------------------------------------------------------
# 4. 时间确定性：流式分块评估 == 批量评估
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "scenario",
    ["scenario_intrusion_privacy", "scenario_stealth_privacy", "scenario_normal_baseline"],
)
def test_streaming_and_batch_evaluation_identical(
    pipeline: IngestionPipeline, rules, scenario: str
) -> None:
    result = pipeline.ingest_scenario_dir(_scenario(scenario))
    session = pipeline._session

    # 从库中按事件时间读回（与管道内部排序键一致）
    orm_rows = session.scalars(
        select(NormalizedEventORM)
        .where(NormalizedEventORM.batch_id == result.batch_id)
        .order_by(NormalizedEventORM.timestamp, NormalizedEventORM.event_id)
    ).all()
    events = [to_domain_event(row) for row in orm_rows]
    assert len(events) == result.events_ingested

    batch_alerts = RuleEngine(rules).evaluate_batch(events)

    # 流式：按时间顺序每 7 条一块调用 evaluate_event，引擎状态跨块延续
    streamed: list[AlertCandidate] = []
    stream_engine = RuleEngine(rules)
    for start in range(0, len(events), 7):
        for event in events[start : start + 7]:
            streamed.extend(stream_engine.evaluate_event(event))

    assert _alert_signature(streamed) == _alert_signature(batch_alerts)
    assert {alert.rule_id for alert in streamed} == set(result.triggered_rule_ids)
    assert len(streamed) == result.alerts_created
