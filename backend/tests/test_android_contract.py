"""二期 Android 契约测试：AndroidLogcatParser 解析契约 + ANDR-001 端到端 OCP 契约。

断言口径：
* 样例 ``sample_logcat.log`` 共 42 行（含首行分隔行），跳过分隔行后恰好产出 41 条事件；
* 带尾随空格的 TAG（``AppOps :`` / ``Zygote  :``）被正确识别并去除空白；
* 8 条 permission_use：2 条后台成功（CAMERA / READ_CONTACTS）、2 条 finishOperation
  为 unknown、PermissionManager granted=true 记 success，其余中性 system_event；
* Telecom / WifiService 等干扰行不产 permission_use（Telecom 降级 system_event、
  WifiService 整行忽略）；
* 端到端仅新增解析器与 YAML 规则、零引擎改动产出恰好 2 条 ANDR-001 告警，
  alerts / alert_events 证据链完整回溯到原始 logcat 事件行。
"""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.database import create_db_engine, init_db
from app.domain.models import NormalizedEvent
from app.engine.pipeline import IngestionPipeline
from app.engine.rule_loader import RuleDefinition, load_rules_from_dir
from app.parsers.android_logcat import AndroidLogcatParser
from app.parsers.base import ParseContext
from app.parsers.registry import create_default_registry
from app.repositories.alert_repo import AlertRepository
from app.repositories.orm_models import AlertEventORM, AlertORM, NormalizedEventORM

REPO_ROOT = Path(__file__).resolve().parents[2]
SAMPLE_LOG = REPO_ROOT / "datasets" / "android_sample" / "sample_logcat.log"
RULES_DIR = Path("rules") if Path("rules").is_dir() else REPO_ROOT / "backend" / "rules"

#: 样例第 17/24 行 PermissionManager、第 18/19/25/27/28/41 行 AppOps 的敏感权限命中行号。
PERMISSION_USE_LINES = frozenset({17, 18, 19, 24, 25, 27, 28, 41})
#: 命中 ANDR-001 的两条后台成功事件所在行（startOperation ... mode=ALLOWING while-in-use=false）。
BACKGROUND_SUCCESS_LINES = frozenset({18, 25})


@pytest.fixture(scope="module")
def sample_lines() -> list[str]:
    return SAMPLE_LOG.read_text(encoding="utf-8").splitlines()


@pytest.fixture(scope="module")
def parsed_events(sample_lines: list[str]) -> list[NormalizedEvent]:
    context = ParseContext(batch_id="batch_contract", default_host="pixel-6", default_year=2026)
    return AndroidLogcatParser().parse_lines(sample_lines, context)


def _by_line(events: list[NormalizedEvent]) -> dict[int, NormalizedEvent]:
    return {event.line_number: event for event in events}


# ---------------------------------------------------------------------------
# 1. AndroidLogcatParser 解析契约
# ---------------------------------------------------------------------------


def test_sample_has_42_lines_and_produces_41_events(
    sample_lines: list[str], parsed_events: list[NormalizedEvent]
) -> None:
    assert len(sample_lines) == 42
    assert sample_lines[0].strip() == "--------- beginning of system"
    # 跳过分隔行后每行一条事件，无丢弃、无双计
    assert len(parsed_events) == 41
    assert len({event.event_id for event in parsed_events}) == 41
    assert all(event.platform.value == "android" for event in parsed_events)
    assert all(event.source_type.value == "logcat" for event in parsed_events)


def test_tags_with_trailing_spaces_are_recognized(
    parsed_events: list[NormalizedEvent],
) -> None:
    by_line = _by_line(parsed_events)
    # 第 9 行 ``Zygote  :``（双尾随空格）→ 中性 system_event，actor_process 即去空白后的 TAG
    zygote = by_line[9]
    assert zygote.action.value == "system_event"
    assert zygote.actor_process == "Zygote"
    # 第 18 行 ``AppOps :``（单尾随空格）→ permission_use，metadata.tag 已归一化
    appops = by_line[18]
    assert appops.action.value == "permission_use"
    assert appops.metadata["tag"] == "AppOps"


def test_permission_use_rows_count_and_shape(
    parsed_events: list[NormalizedEvent],
) -> None:
    permission_events = [e for e in parsed_events if e.action.value == "permission_use"]
    assert len(permission_events) == 8
    assert {e.line_number for e in permission_events} == PERMISSION_USE_LINES
    for event in permission_events:
        assert event.outcome.value in {"success", "unknown"}
        assert event.risk_domain.value == "privacy"
        assert event.resource_type.value == "permission"
        assert event.resource_target is not None
        assert event.resource_target.startswith("android.permission.")
        assert set(event.metadata) == {"background", "tag", "op"}


def test_background_success_events_camera_and_read_contacts(
    parsed_events: list[NormalizedEvent],
) -> None:
    background = [
        e
        for e in parsed_events
        if e.action.value == "permission_use"
        and e.outcome.value == "success"
        and e.metadata.get("background") is True
    ]
    assert {e.line_number for e in background} == BACKGROUND_SUCCESS_LINES
    targets = {e.resource_target for e in background}
    assert targets == {"android.permission.CAMERA", "android.permission.READ_CONTACTS"}
    for event in background:
        assert event.actor_user == "10231"
        assert event.actor_process == "com.shadow.flashlight"
    camera = next(e for e in background if e.line_number == 18)
    assert camera.metadata["op"] == "CAMERA"
    contacts = next(e for e in background if e.line_number == 25)
    assert contacts.metadata["op"] == "READ_CONTACTS"


def test_finish_operation_outcome_is_unknown(
    parsed_events: list[NormalizedEvent],
) -> None:
    by_line = _by_line(parsed_events)
    # 第 28 / 41 行 finishOperation：属敏感权限命中，但无放行标记 → outcome=unknown
    for line, op in ((28, "CAMERA"), (41, "READ_CONTACTS")):
        event = by_line[line]
        assert event.action.value == "permission_use"
        assert event.outcome.value == "unknown"
        assert event.metadata["op"] == op
        assert event.metadata["background"] is False
    # 反向门禁：finishOperation 行绝不能混进「后台成功」集合
    assert not BACKGROUND_SUCCESS_LINES & {28, 41}


def test_telecom_and_wifiservice_noise_never_yields_permission_use(
    sample_lines: list[str], parsed_events: list[NormalizedEvent]
) -> None:
    telecom_line, wifi_line = 37, 36
    assert re.search(r"CAMERA|camera", sample_lines[telecom_line - 1])
    assert re.search(r"\buid=", sample_lines[wifi_line - 1])

    by_line = _by_line(parsed_events)
    # Telecom 行含 ``camera use`` 字样：TAG 不在权限标签内，降级为中性 system_event
    telecom = by_line[telecom_line]
    assert telecom.action.value == "system_event"
    assert telecom.actor_process == "Telecom"
    assert telecom.risk_domain.value == "neutral"
    # WifiService 行含 ``uid=`` 干扰字段：有完整 logcat 头部故仍产事件，但绝不升级为权限事件
    wifi = by_line[wifi_line]
    assert wifi.action.value == "system_event"
    assert wifi.actor_process == "WifiService"
    assert wifi.resource_target is None
    permission_lines = {e.line_number for e in parsed_events if e.action.value == "permission_use"}
    assert wifi_line not in permission_lines and telecom_line not in permission_lines
    noise = sum(1 for e in parsed_events if e.action.value == "system_event")
    assert noise == 41 - len(PERMISSION_USE_LINES)


# ---------------------------------------------------------------------------
# 2. 端到端 OCP 开闭原则契约：解析器 + YAML 规则，零引擎改动 → ANDR-001
# ---------------------------------------------------------------------------


@pytest.fixture
def pipeline(tmp_path: Path) -> IngestionPipeline:
    engine = create_db_engine(f"sqlite:///{tmp_path / 'android_contract.db'}")
    init_db(engine)
    with Session(engine) as session:
        yield IngestionPipeline(session, create_default_registry(), load_rules_from_dir(RULES_DIR))
    engine.dispose()


def test_end_to_end_android_pipeline_emits_two_andr001_alerts(
    pipeline: IngestionPipeline, sample_lines: list[str]
) -> None:
    # OCP 前提：仅注册新解析器 + 新增 YAML 规则即可走通管道，无需触碰引擎代码
    assert "logcat" in vars(AndroidLogcatParser) or AndroidLogcatParser.source_type.value == "logcat"
    assert any(rule.id == "ANDR-001" for rule in pipeline.rules)

    result = pipeline.ingest_sources(
        "android-sample-contract",
        [("logcat", sample_lines)],
        mode="upload",
        platform="android",
    )
    assert result.events_ingested == 41
    assert result.alerts_created == 2
    assert result.triggered_rule_ids == ["ANDR-001"]

    session = pipeline._session
    stored = session.execute(
        select(func.count())
        .select_from(NormalizedEventORM)
        .where(NormalizedEventORM.batch_id == result.batch_id)
    ).scalar_one()
    assert stored == result.events_ingested

    alerts = session.scalars(
        select(AlertORM).where(AlertORM.batch_id == result.batch_id).order_by(AlertORM.first_seen)
    ).all()
    assert len(alerts) == 2
    for alert in alerts:
        assert alert.rule_id == "ANDR-001"
        assert alert.severity == "high"
        assert alert.risk_domain == "privacy"
        assert alert.stage == "privacy_collection"
        assert alert.status == "open"
        assert alert.event_count == 1
        assert "com.shadow.flashlight" in (alert.actor_summary or "")

    # 两条告警分别对应 CAMERA 与 READ_CONTACTS 的后台成功事件
    by_target = {alert.target_summary: alert for alert in alerts}
    assert set(by_target) == {
        "android.permission.CAMERA",
        "android.permission.READ_CONTACTS",
    }
    assert by_target["android.permission.CAMERA"].first_seen.hour == 3
    assert by_target["android.permission.CAMERA"].first_seen.minute == 41
    assert by_target["android.permission.READ_CONTACTS"].first_seen.second == 8

    # 证据链：alert_events ↔ normalized_events 完整关联回原始 logcat 行
    alert_repo = AlertRepository(session)
    expected_lines = sorted(BACKGROUND_SUCCESS_LINES)
    actual_lines: list[int] = []
    for alert in alerts:
        links = session.execute(
            select(AlertEventORM.event_id).where(AlertEventORM.alert_id == alert.alert_id)
        ).scalars().all()
        assert len(links) == 1
        evidence = alert_repo.get_evidence_events(alert.alert_id)
        assert len(evidence) == alert.event_count == 1
        event = evidence[0]
        assert event.batch_id == result.batch_id
        assert event.source_type == "logcat"
        assert event.platform == "android"
        assert event.action == "permission_use"
        assert event.outcome == "success"
        assert event.metadata_json["background"] is True
        assert event.resource_target == alert.target_summary
        assert event.raw_log.strip() == sample_lines[event.line_number - 1].strip()
        actual_lines.append(event.line_number)
    assert actual_lines == expected_lines
