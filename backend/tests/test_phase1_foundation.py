"""Phase 1 基础骨架单元测试。

覆盖：
1. ``Settings`` 默认值、``LOGSENTINEL_*`` 环境变量覆盖与 ``llm_enabled``；
2. SQLite 磁盘临时库：WAL/NORMAL/外键 PRAGMA、6 张表、4 个索引、外键约束生效；
3. ``NormalizedEvent`` 与全部 8 个枚举的校验（含 naive/带时区 timestamp 归一化 UTC）；
4. FastAPI TestClient 访问 ``GET /api/v1/health``（临时 SQLite 库 + monkeypatch）；
5. ``datasets/scenarios`` 三套场景包与 Android 样例文件的存在性与格式合规
   （Task B1 尚未生成时自动 skip，不阻塞其余测试）。
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import inspect, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.database import create_db_engine, init_db, reset_engine, set_engine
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
)
from app.main import app as fastapi_app
from app.repositories.orm_models import NormalizedEventORM

# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------

EXPECTED_TABLES = {
    "ingest_batches",
    "normalized_events",
    "rules",
    "alerts",
    "incidents",
    "alert_events",
}

EXPECTED_INDEXES = {
    "idx_events_batch_ts",
    "idx_events_source_domain",
    "idx_alerts_incident_sev",
    "idx_incidents_batch_status",
}

_SETTINGS_ENV_KEYS = (
    "LOGSENTINEL_APP_NAME",
    "LOGSENTINEL_DATABASE_URL",
    "LOGSENTINEL_RULES_DIR",
    "LOGSENTINEL_DATASETS_DIR",
    "LOGSENTINEL_LLM_BASE_URL",
    "LOGSENTINEL_LLM_API_KEY",
    "LOGSENTINEL_LLM_MODEL",
    "LOGSENTINEL_LLM_TIMEOUT",
)

# backend/tests/xxx.py -> 仓库根目录
REPO_ROOT = Path(__file__).resolve().parents[2]
SCENARIOS_DIR = REPO_ROOT / "datasets" / "scenarios"
ANDROID_SAMPLE = REPO_ROOT / "datasets" / "android_sample" / "sample_logcat.log"

SCENARIO_NAMES = (
    "scenario_intrusion_privacy",
    "scenario_stealth_privacy",
    "scenario_normal_baseline",
)
SCENARIO_FILES = ("auth.log", "syslog", "audit.log", "manifest.json")

# RFC3164: "Dec  1 02:14:09 hostname sshd[123]: ..."
RFC3164_RE = re.compile(r"^[A-Z][a-z]{2} +\d{1,2} \d{2}:\d{2}:\d{2} \S+ \S+.*$")
# ISO8601: "2026-12-01T02:14:09+08:00 hostname proc: ..."
ISO_SYSLOG_RE = re.compile(r"^20\d{2}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}\S* \S+ \S+.*$")
# auditd: "type=SYSCALL msg=audit(1699999999.123:456): ..."
AUDIT_RE = re.compile(r"^type=\S+ msg=(?:audit\(\d+\.\d+:\d+\)|\S+)")
AUDIT_SERIAL_RE = re.compile(r"msg=audit\(\d+\.\d+:(\d+)\)")
# logcat -v threadtime: "MM-DD HH:MM:SS.mmm  PID  TID LEVEL TAG: message"
LOGCAT_RE = re.compile(r"^\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3}\s+\d+\s+\d+\s+[VDIWEF]\s+\S.*?:\s")


# ---------------------------------------------------------------------------
# 1. Settings
# ---------------------------------------------------------------------------


@pytest.fixture
def clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in _SETTINGS_ENV_KEYS:
        monkeypatch.delenv(key, raising=False)


def test_settings_defaults(clean_env: None) -> None:
    settings = get_settings()
    assert settings == Settings()
    assert settings.app_name == "LogSentinel"
    assert settings.database_url == "sqlite:///./logsentinel.db"
    assert settings.rules_dir == "./rules"
    assert settings.datasets_dir == "../datasets/scenarios"
    assert settings.llm_base_url == "https://api.openai.com/v1"
    assert settings.llm_api_key == ""
    assert settings.llm_model == "gpt-4o-mini"
    assert settings.llm_timeout == 90
    assert settings.llm_enabled is False


def test_settings_env_override(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LOGSENTINEL_APP_NAME", "SentinelX")
    monkeypatch.setenv("LOGSENTINEL_DATABASE_URL", "sqlite:///./custom.db")
    monkeypatch.setenv("LOGSENTINEL_RULES_DIR", "/tmp/rules")
    monkeypatch.setenv("LOGSENTINEL_DATASETS_DIR", "/tmp/datasets")
    monkeypatch.setenv("LOGSENTINEL_LLM_BASE_URL", "http://127.0.0.1:11434/v1")
    monkeypatch.setenv("LOGSENTINEL_LLM_API_KEY", "sk-test-key")
    monkeypatch.setenv("LOGSENTINEL_LLM_MODEL", "gpt-4o")
    monkeypatch.setenv("LOGSENTINEL_LLM_TIMEOUT", "30")
    settings = get_settings()
    assert settings.app_name == "SentinelX"
    assert settings.database_url == "sqlite:///./custom.db"
    assert settings.rules_dir == "/tmp/rules"
    assert settings.datasets_dir == "/tmp/datasets"
    assert settings.llm_base_url == "http://127.0.0.1:11434/v1"
    assert settings.llm_api_key == "sk-test-key"
    assert settings.llm_model == "gpt-4o"
    assert settings.llm_timeout == 30  # 字符串环境变量按类型注解转换
    assert settings.llm_enabled is True


def test_llm_enabled_blank_key_is_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LOGSENTINEL_LLM_API_KEY", "   ")
    assert get_settings().llm_enabled is False


# ---------------------------------------------------------------------------
# 2. SQLite WAL 建表 / 索引 / 外键
# ---------------------------------------------------------------------------


@pytest.fixture
def disk_engine(tmp_path: Path):
    """磁盘临时库（非 :memory:），建表后交出引擎。"""
    engine = create_db_engine(f"sqlite:///{tmp_path / 'phase1.db'}")
    init_db(engine)
    yield engine
    engine.dispose()


def test_sqlite_pragmas(disk_engine) -> None:
    with disk_engine.connect() as conn:
        journal_mode = str(conn.execute(text("PRAGMA journal_mode")).scalar())
        foreign_keys = int(conn.execute(text("PRAGMA foreign_keys")).scalar())
        synchronous = int(conn.execute(text("PRAGMA synchronous")).scalar())
    assert journal_mode.lower() == "wal"
    assert foreign_keys == 1
    assert synchronous == 1  # NORMAL


def test_schema_has_six_tables_and_four_indexes(disk_engine) -> None:
    tables = set(inspect(disk_engine).get_table_names())
    assert EXPECTED_TABLES <= tables

    with disk_engine.connect() as conn:
        indexes = {
            row[0]
            for row in conn.execute(
                text("SELECT name FROM sqlite_master WHERE type='index' AND name IS NOT NULL")
            )
        }
    assert EXPECTED_INDEXES <= indexes


def test_foreign_key_rejects_invalid_batch_id(disk_engine) -> None:
    with Session(disk_engine) as session:
        session.add(
            NormalizedEventORM(
                event_id="evt_orphan",
                batch_id="batch_does_not_exist",
                timestamp=datetime(2026, 12, 1, 2, 14, 9, tzinfo=timezone.utc),
                platform="linux",
                source_type="auth",
                host="ubuntu-dev",
                action="auth_failed",
                resource_type="host",
            )
        )
        with pytest.raises(IntegrityError):
            session.flush()


# ---------------------------------------------------------------------------
# 3. 枚举与 NormalizedEvent
# ---------------------------------------------------------------------------

ENUM_CASES = [
    (Platform, {"linux", "android"}),
    (SourceType, {"auth", "syslog", "auditd", "logcat"}),
    (
        ActionType,
        {
            "auth_failed",
            "auth_success",
            "privilege_escalation",
            "account_change",
            "process_exec",
            "service_anomaly",
            "file_read",
            "file_write",
            "device_access",
            "permission_use",
            "clipboard_read",
            "background_data_access",
            "system_event",
        },
    ),
    (ResourceType, {"host", "account", "file", "device", "process", "network", "permission"}),
    (OutcomeType, {"success", "failure", "unknown"}),
    (RiskDomain, {"security", "privacy", "neutral"}),
    (Severity, {"info", "low", "medium", "high", "critical"}),
    (IncidentStatus, {"open", "investigating", "confirmed", "false_positive", "resolved"}),
]


@pytest.mark.parametrize(("enum_cls", "expected_values"), ENUM_CASES)
def test_enum_members_and_str_mixin(enum_cls, expected_values: set[str]) -> None:
    assert issubclass(enum_cls, str)
    assert {member.value for member in enum_cls} == expected_values


def _make_event(**overrides):
    data = {
        "batch_id": "batch_001",
        "timestamp": datetime(2026, 12, 1, 2, 14, 9),
        "source_type": "auth",
        "host": "ubuntu-dev",
        "action": "auth_failed",
        "resource_type": "host",
    }
    data.update(overrides)
    return NormalizedEvent(**data)


def test_normalized_event_defaults() -> None:
    event = _make_event()
    assert event.event_id.startswith("evt_") and len(event.event_id) > 4
    assert event.platform is Platform.linux
    assert event.source_type is SourceType.auth
    assert event.action is ActionType.auth_failed
    assert event.outcome is OutcomeType.unknown
    assert event.risk_domain is RiskDomain.neutral
    assert event.actor_user is None
    assert event.actor_pid is None
    assert event.severity_hint is None
    assert event.metadata == {}
    assert event.raw_log == ""
    assert event.line_number == 0


def test_normalized_event_naive_timestamp_becomes_utc() -> None:
    event = _make_event(timestamp=datetime(2026, 12, 1, 2, 14, 9))
    assert event.timestamp.tzinfo is not None
    assert event.timestamp.utcoffset() == timedelta(0)
    # 无时区按 UTC 解释，墙上时间不变
    assert event.timestamp == datetime(2026, 12, 1, 2, 14, 9, tzinfo=timezone.utc)


@pytest.mark.parametrize(
    ("payload", "expected_utc"),
    [
        # 带 +08:00 时区的 datetime -> 换算 UTC
        (datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone(timedelta(hours=8))),
         datetime(2026, 12, 1, 2, 0, 0, tzinfo=timezone.utc)),
        # ISO8601 字符串（解析器输出常见形态）
        ("2026-12-01T10:00:00+08:00", datetime(2026, 12, 1, 2, 0, 0, tzinfo=timezone.utc)),
        # UTC Z 字符串
        ("2026-12-01T02:00:00Z", datetime(2026, 12, 1, 2, 0, 0, tzinfo=timezone.utc)),
    ],
)
def test_normalized_event_timestamp_normalized_to_utc(payload, expected_utc: datetime) -> None:
    event = _make_event(timestamp=payload)
    assert event.timestamp.utcoffset() == timedelta(0)
    assert event.timestamp == expected_utc


def test_normalized_event_accepts_enum_instances() -> None:
    event = _make_event(
        platform=Platform.android,
        source_type=SourceType.logcat,
        action=ActionType.permission_use,
        resource_type=ResourceType.permission,
        outcome=OutcomeType.success,
        risk_domain=RiskDomain.privacy,
        severity_hint=Severity.high,
    )
    assert event.platform is Platform.android
    assert event.severity_hint is Severity.high


def test_normalized_event_rejects_invalid_values() -> None:
    with pytest.raises(ValidationError):
        _make_event(action="not_an_action")
    with pytest.raises(ValidationError):
        _make_event(risk_domain="paranoid")
    with pytest.raises(ValidationError):
        _make_event(severity_hint="mega")
    with pytest.raises(ValidationError):
        _make_event(actor_pid="abc")


def test_normalized_event_requires_core_fields() -> None:
    with pytest.raises(ValidationError):
        NormalizedEvent(
            batch_id="b1",
            timestamp=datetime(2026, 12, 1),
            host="h",
            action="auth_failed",
            resource_type="host",
        )  # 缺 source_type
    with pytest.raises(ValidationError):
        NormalizedEvent()  # 全缺


# ---------------------------------------------------------------------------
# 4. GET /api/v1/health
# ---------------------------------------------------------------------------


@pytest.fixture
def temp_db_engine(tmp_path: Path):
    """把进程级默认引擎切到临时 SQLite 库，避免 lifespan init_db 污染真实库文件。"""
    engine = create_db_engine(f"sqlite:///{tmp_path / 'health.db'}")
    set_engine(engine)
    yield engine
    reset_engine()


def test_health_endpoint(temp_db_engine, clean_env: None) -> None:
    with TestClient(fastapi_app) as client:
        response = client.get("/api/v1/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["app"] == "LogSentinel"
    assert body["database"] == "sqlite_wal"
    assert set(body) == {"status", "app", "database"}
    # lifespan 已在临时库上建表
    assert "normalized_events" in set(inspect(temp_db_engine).get_table_names())


def test_health_endpoint_reports_overridden_app_name(temp_db_engine, monkeypatch) -> None:
    monkeypatch.setenv("LOGSENTINEL_APP_NAME", "RenamedSentinel")
    with TestClient(fastapi_app) as client:
        response = client.get("/api/v1/health")
    assert response.status_code == 200
    assert response.json()["app"] == "RenamedSentinel"


# ---------------------------------------------------------------------------
# 5. 场景包与 Android 样例完整性（Task B1 未生成时 skip）
# ---------------------------------------------------------------------------


def _nonempty_lines(path: Path) -> list[str]:
    return [line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _skip_if_missing(pack: Path, files: tuple[str, ...]) -> None:
    missing = [name for name in files if not (pack / name).is_file()]
    if missing:
        pytest.skip(f"Task B1 场景包尚未生成，缺少: {pack.name}/{', '.join(missing)}")


@pytest.mark.parametrize("scenario", SCENARIO_NAMES)
def test_scenario_package_complete_and_wellformed(scenario: str) -> None:
    pack = SCENARIOS_DIR / scenario
    _skip_if_missing(pack, SCENARIO_FILES)

    for name in ("auth.log", "syslog"):
        lines = _nonempty_lines(pack / name)
        assert len(lines) >= 10, f"{scenario}/{name} 行数过少: {len(lines)}"
        for line in lines:
            assert RFC3164_RE.match(line) or ISO_SYSLOG_RE.match(line), (
                f"{scenario}/{name} 不符合 syslog 格式: {line!r}"
            )

    audit_lines = _nonempty_lines(pack / "audit.log")
    assert len(audit_lines) >= 10, f"{scenario}/audit.log 行数过少: {len(audit_lines)}"
    for line in audit_lines:
        assert AUDIT_RE.match(line), f"{scenario}/audit.log 不符合 auditd 格式: {line!r}"

    # 真实 auditd 单次系统调用 = 多条共享同一 serial 的记录（SYSCALL/CWD/PATH/PROCTITLE）
    serial_counts: dict[str, int] = {}
    for line in audit_lines:
        match = AUDIT_SERIAL_RE.search(line)
        if match:
            serial_counts[match.group(1)] = serial_counts.get(match.group(1), 0) + 1
    assert serial_counts, f"{scenario}/audit.log 未找到 msg=audit(epoch:serial) 记录"
    assert max(serial_counts.values()) >= 3, (
        f"{scenario}/audit.log 缺少同 serial 多行系统调用记录"
    )

    manifest = json.loads((pack / "manifest.json").read_text(encoding="utf-8"))
    assert isinstance(manifest, dict), f"{scenario}/manifest.json 必须是 JSON 对象"
    assert manifest, f"{scenario}/manifest.json 为空"
    blob = json.dumps(manifest, ensure_ascii=False)
    assert scenario in blob or any(name in blob for name in SCENARIO_FILES[:-1]), (
        f"{scenario}/manifest.json 未引用场景名或日志文件"
    )


def test_android_logcat_sample_wellformed() -> None:
    if not ANDROID_SAMPLE.is_file():
        pytest.skip(f"Task B1 Android 样例尚未生成: {ANDROID_SAMPLE}")

    lines = _nonempty_lines(ANDROID_SAMPLE)
    entry_lines = [line for line in lines if not line.startswith("--------- beginning of ")]
    assert len(entry_lines) >= 10, f"sample_logcat.log 行数过少: {len(entry_lines)}"
    for line in entry_lines:
        assert LOGCAT_RE.match(line), f"不符合 logcat -v threadtime 格式: {line!r}"

    content = ANDROID_SAMPLE.read_text(encoding="utf-8")
    assert "CAMERA" in content, "sample_logcat.log 应包含摄像头权限调用样本"
    assert "READ_CONTACTS" in content, "sample_logcat.log 应包含通讯录权限调用样本"
