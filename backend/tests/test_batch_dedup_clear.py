"""批次查重/追加与清空删除的回归测试。

覆盖范围（与 ``tests/test_bugfixes_html_llm.py`` 同隔离约定，互不干扰）：

* ``DELETE /api/v1/batches`` 清空全部批次：返回 cleared/deleted_count，五张批次
  数据表归零，而 ``rules``（含用户在线覆写）与 ``system_settings``（运行期 LLM
  配置）完整保留。
* ``POST /api/v1/ingest/upload/check``：上传前后 duplicate 翻转、existing_batch /
  matched_files 回填，GitHub HTML ``rawLines`` 包装版与原始纯文本内容一致时同样命中。
* ``POST /api/v1/ingest/upload`` 的 ``duplicate_action``：new 新开批次；append 指定
  目标批次时统计按全量回填、返回体只计本次新增；append 缺省目标自动命中最近重复
  批次；目标不存在返 404。
* 旧库历史批次无 ``batch_source_fingerprints`` 记录时，按名称 + 事件数 + 首末条
  原文兜底命中。
* 删除单批次 / 清空全部批次级联清理指纹表，同一日志再次 check 回到 duplicate=False。
* ``POST /api/v1/ingest/push/check`` 与 ``/ingest/push`` 的查重、new、append 行为。

隔离约定：每测试独立临时 SQLite 库 + 新建 FastAPI 实例（完整 lifespan）；LLM 一律
monkeypatch 注入离线环境变量，运行期 LLM 配置只写库不探测网络。
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

import app.services.replay_service as replay_service_module
from app.core.database import create_db_engine, get_engine, reset_engine, set_engine
from app.main import create_app
from app.parsers.base import ParseContext
from app.parsers.registry import create_default_registry
from app.repositories.orm_models import (
    AlertORM,
    BatchSourceFingerprintORM,
    IngestBatchORM,
    IncidentORM,
    NormalizedEventORM,
    RuleORM,
    SystemSettingORM,
)

#: 已证实可全量解析且触发爆破告警的 PAM 失败行（7 行 / 7 事件 / >=1 告警）。
def _pam_lines(minute: int = 16) -> list[str]:
    return [
        f"Jun 14 15:{minute:02d}:0{i} combo sshd(pam_unix)[1993{i}]: authentication failure; "
        "logname= uid=0 euid=0 tty=NODEVssh ruser= rhost=218.188.2.4  user=root"
        for i in range(1, 8)
    ]


# --------------------------------------------------------------------------- 基础设施


@pytest.fixture(autouse=True)
def isolated_db(tmp_path: Path):
    """把默认引擎切到 tmp_path 临时库，测试结束释放并复位为配置默认值。"""
    engine = create_db_engine(f"sqlite:///{tmp_path / 'batch_dedup_test.db'}")
    set_engine(engine)
    yield engine
    reset_engine()
    engine.dispose()


@pytest.fixture(autouse=True)
def offline_llm(monkeypatch: pytest.MonkeyPatch):
    """钉死 LOGSENTINEL_* 环境变量：无 .env 串扰，未配置运行期行时必走离线模板。"""
    monkeypatch.setenv("LOGSENTINEL_LLM_API_KEY", "")
    monkeypatch.setenv("LOGSENTINEL_LLM_BASE_URL", "http://127.0.0.1:9/v1")
    monkeypatch.setenv("LOGSENTINEL_LLM_MODEL", "test-model")
    monkeypatch.setenv("LOGSENTINEL_LLM_TIMEOUT", "1")


@pytest.fixture
def client() -> TestClient:
    """重建 ReplayService 单例并进入 TestClient 上下文执行 lifespan（建表 + 同步规则）。"""
    replay_service_module._replay_service = None
    try:
        with TestClient(create_app()) as instance:
            yield instance
    finally:
        replay_service_module._replay_service = None


def _upload(client: TestClient, filename: str, lines: list[str], **form) -> dict:
    response = client.post(
        "/api/v1/ingest/upload",
        files=[("files", (filename, "\n".join(lines).encode("utf-8"), "text/plain"))],
        data={"source_type": "auto", **form},
    )
    assert response.status_code == 200, response.text
    return response.json()


def _upload_check(client: TestClient, filename: str, lines: list[str]) -> dict:
    response = client.post(
        "/api/v1/ingest/upload/check",
        files=[("files", (filename, "\n".join(lines).encode("utf-8"), "text/plain"))],
        data={"source_type": "auto"},
    )
    assert response.status_code == 200, response.text
    return response.json()


def _push_payload(lines: list[str], *, host: str = "edge-node-01", **extra) -> dict:
    return {"platform": "linux", "source_type": "auth", "host": host, "lines": lines, **extra}


def _push(client: TestClient, lines: list[str], **extra) -> dict:
    response = client.post("/api/v1/ingest/push", json=_push_payload(lines, **extra))
    assert response.status_code == 200, response.text
    return response.json()


def _push_check(client: TestClient, lines: list[str], *, host: str = "edge-node-01") -> dict:
    response = client.post("/api/v1/ingest/push/check", json=_push_payload(lines, host=host))
    assert response.status_code == 200, response.text
    return response.json()


def _table_count(model) -> int:
    with Session(get_engine()) as session:
        return session.scalar(select(func.count()).select_from(model))


def _batch_row(batch_id: str) -> IngestBatchORM:
    with Session(get_engine()) as session:
        row = session.get(IngestBatchORM, batch_id)
        assert row is not None
        return row


def _assert_batch_tables_empty() -> None:
    for model in (
        IngestBatchORM,
        NormalizedEventORM,
        AlertORM,
        IncidentORM,
        BatchSourceFingerprintORM,
    ):
        assert _table_count(model) == 0, f"{model.__tablename__} 未清空"


# --------------------------------------------------------------------------- 场景 1：清空全部批次


class TestClearAllBatches:
    def test_clear_wipes_batch_data_but_keeps_rules_and_settings(self, client: TestClient) -> None:
        # 运行期 LLM 配置（save 只落库不探测网络）。
        saved = client.put(
            "/api/v1/system/llm-config",
            json={
                "base_url": "https://api.deepseek.com/v1",
                "model": "deepseek-chat",
                "timeout": 25,
                "api_key": "sk-clear-guard-0987654321",
            },
        )
        assert saved.status_code == 200, saved.text

        # 用户在线覆写：停用一条规则，清空后必须保留。
        rules_before = client.get("/api/v1/rules").json()
        assert rules_before
        patched_id = rules_before[0]["rule_id"]
        assert client.patch(
            f"/api/v1/rules/{patched_id}", json={"enabled": False}
        ).status_code == 200
        rule_count = _table_count(RuleORM)
        assert rule_count == len(rules_before)

        # 一份上传批次（带指纹）+ 一套回放剧本（保证 incidents 非空）。
        upload = _upload(client, "auth_clear.log", _pam_lines())
        assert upload["total_alerts"] >= 1
        replay = client.post(
            "/api/v1/replay/start",
            json={"scenario_id": "scenario_intrusion_privacy", "speed": 0},
        ).json()
        assert replay["status"] == "completed"

        assert _table_count(IngestBatchORM) == 2
        assert _table_count(NormalizedEventORM) > 0
        assert _table_count(AlertORM) > 0
        assert _table_count(IncidentORM) > 0
        assert _table_count(BatchSourceFingerprintORM) >= 1

        response = client.delete("/api/v1/batches")
        assert response.status_code == 200, response.text
        assert response.json() == {"cleared": True, "deleted_count": 2}

        _assert_batch_tables_empty()
        assert client.get("/api/v1/batches").json() == []

        # rules 完整保留：条数不变、用户覆写仍生效。
        rules_after = client.get("/api/v1/rules").json()
        assert len(rules_after) == len(rules_before)
        assert _table_count(RuleORM) == rule_count
        patched = next(item for item in rules_after if item["rule_id"] == patched_id)
        assert patched["enabled"] is False

        # system_settings 完整保留：运行期 LLM 配置仍是 runtime 来源。
        assert _table_count(SystemSettingORM) == 1
        view = client.get("/api/v1/system/llm-config").json()
        assert view["source"] == "runtime"
        assert view["status"] == "connected"
        assert view["model"] == "deepseek-chat"
        assert view["timeout"] == 25.0
        assert view["has_api_key"] is True

    def test_clear_empty_db_returns_zero(self, client: TestClient) -> None:
        response = client.delete("/api/v1/batches")
        assert response.status_code == 200
        assert response.json() == {"cleared": True, "deleted_count": 0}
        _assert_batch_tables_empty()


# --------------------------------------------------------------------------- 场景 2：上传查重


class TestUploadDuplicateCheck:
    def test_check_flips_after_upload_with_batch_and_files(self, client: TestClient) -> None:
        lines = _pam_lines()
        before = _upload_check(client, "auth_dedup.log", lines)
        assert before == {"duplicate": False, "existing_batch": None, "matched_files": []}

        batch_id = _upload(client, "auth_dedup.log", lines)["batch_id"]

        after = _upload_check(client, "auth_dedup.log", lines)
        assert after["duplicate"] is True
        assert after["existing_batch"]["batch_id"] == batch_id
        assert after["matched_files"] == ["auth_dedup.log"]

    def test_github_html_wrapper_hits_same_content_plain_upload(self, client: TestClient) -> None:
        lines = _pam_lines()
        batch_id = _upload(client, "auth_raw.log", lines)["batch_id"]

        github_html = (
            '<!DOCTYPE html><html lang="en"><body>'
            '<script type="application/json">{"payload":{"blob":{"rawLines":'
            f"{json.dumps(lines)}}}}}}}</script>"
            "</body></html>"
        ).encode("utf-8")
        response = client.post(
            "/api/v1/ingest/upload/check",
            files=[("files", ("Linux_2k.log", github_html, "text/plain"))],
            data={"source_type": "auto"},
        )
        assert response.status_code == 200, response.text
        payload = response.json()
        assert payload["duplicate"] is True
        assert payload["existing_batch"]["batch_id"] == batch_id
        assert payload["matched_files"] == ["Linux_2k.log"]


# --------------------------------------------------------------------------- 场景 3：上传 new / append


class TestUploadDuplicateAction:
    def test_new_creates_separate_batch_even_when_duplicate(self, client: TestClient) -> None:
        lines = _pam_lines()
        first = _upload(client, "auth_new.log", lines)
        second = _upload(client, "auth_new.log", lines, duplicate_action="new")
        assert first["appended"] is False
        assert second["appended"] is False
        assert second["batch_id"] != first["batch_id"]
        assert _table_count(IngestBatchORM) == 2

    def test_append_with_target_accumulates_stats_but_reports_delta(self, client: TestClient) -> None:
        first = _upload(client, "auth_part1.log", _pam_lines(minute=16))
        assert first["total_events"] == 7
        assert first["total_alerts"] >= 1

        second = _upload(
            client, "auth_part2.log", _pam_lines(minute=17),
            duplicate_action="append", target_batch_id=first["batch_id"],
        )
        assert second["appended"] is True
        assert second["batch_id"] == first["batch_id"]
        # 返回体只计本次新增。
        assert second["total_events"] == 7

        assert _table_count(IngestBatchORM) == 1
        row = _batch_row(first["batch_id"])
        assert row.total_events == 14
        assert row.total_alerts == first["total_alerts"] + second["total_alerts"]
        with Session(get_engine()) as session:
            assert session.scalar(
                select(func.count()).select_from(NormalizedEventORM)
                .where(NormalizedEventORM.batch_id == first["batch_id"])
            ) == 14
            assert session.scalar(
                select(func.count()).select_from(AlertORM)
                .where(AlertORM.batch_id == first["batch_id"])
            ) == row.total_alerts

        listing = client.get("/api/v1/batches").json()
        assert len(listing) == 1
        assert listing[0]["total_events"] == 14
        assert listing[0]["total_alerts"] == row.total_alerts

    def test_append_without_target_hits_latest_duplicate_batch(self, client: TestClient) -> None:
        lines = _pam_lines()
        _upload(client, "auth_auto.log", lines)
        newer = _upload(client, "auth_auto.log", lines, duplicate_action="new")

        appended = _upload(client, "auth_auto.log", lines, duplicate_action="append")
        assert appended["appended"] is True
        assert appended["batch_id"] == newer["batch_id"]
        assert _table_count(IngestBatchORM) == 2

    def test_append_unknown_target_is_404_and_leaves_no_batch(self, client: TestClient) -> None:
        response = client.post(
            "/api/v1/ingest/upload",
            files=[("files", ("auth_404.log", "\n".join(_pam_lines()).encode("utf-8"), "text/plain"))],
            data={
                "source_type": "auto",
                "duplicate_action": "append",
                "target_batch_id": "bat_nonexistent",
            },
        )
        assert response.status_code == 404
        assert "批次不存在" in response.json()["detail"]
        assert _table_count(IngestBatchORM) == 0


# --------------------------------------------------------------------------- 场景 4：无指纹历史批次兜底


class TestLegacyBatchFallback:
    def test_legacy_batch_without_fingerprint_is_still_detected(self, client: TestClient) -> None:
        lines = _pam_lines()
        parsed = create_default_registry().get("auth").parse_lines(
            lines, ParseContext(batch_id="bat_legacy_001")
        )
        assert len(parsed) == 7

        legacy_id = "bat_legacy_001"
        with Session(get_engine()) as session:
            session.add(
                IngestBatchORM(
                    batch_id=legacy_id, name="legacy_auth.log", mode="upload",
                    platform="linux", status="completed",
                    total_events=len(parsed), total_alerts=0,
                )
            )
            for index in (0, -1):
                event = parsed[index]
                session.add(
                    NormalizedEventORM(
                        event_id=f"evt_legacy_{index}", batch_id=legacy_id,
                        platform="linux", source_type="auth", host="combo",
                        action="login", resource_type="account", outcome="failure",
                        raw_log=event.raw_log,
                        line_number=1 if index == 0 else len(parsed),
                    )
                )
            session.commit()
        assert _table_count(BatchSourceFingerprintORM) == 0

        payload = _upload_check(client, "legacy_auth.log", lines)
        assert payload["duplicate"] is True
        assert payload["existing_batch"]["batch_id"] == legacy_id
        assert payload["matched_files"] == ["legacy_auth.log"]

        # 兜底命中的批次被删除后，同一日志回到未重复状态。
        assert client.delete(f"/api/v1/batches/{legacy_id}").status_code == 200
        assert _upload_check(client, "legacy_auth.log", lines)["duplicate"] is False


# --------------------------------------------------------------------------- 场景 5：删除级联清理指纹


class TestFingerprintCascadeOnDelete:
    def test_delete_single_batch_resets_duplicate_check(self, client: TestClient) -> None:
        lines = _pam_lines()
        batch_id = _upload(client, "auth_del.log", lines)["batch_id"]
        assert _table_count(BatchSourceFingerprintORM) == 1
        assert _upload_check(client, "auth_del.log", lines)["duplicate"] is True

        response = client.delete(f"/api/v1/batches/{batch_id}")
        assert response.status_code == 200
        assert response.json() == {"deleted": True, "batch_id": batch_id}

        _assert_batch_tables_empty()
        assert _upload_check(client, "auth_del.log", lines)["duplicate"] is False

    def test_clear_all_resets_duplicate_check(self, client: TestClient) -> None:
        lines = _pam_lines()
        _upload(client, "auth_clear_dup.log", lines)
        assert _table_count(BatchSourceFingerprintORM) == 1

        assert client.delete("/api/v1/batches").json()["cleared"] is True
        _assert_batch_tables_empty()
        assert _upload_check(client, "auth_clear_dup.log", lines)["duplicate"] is False


# --------------------------------------------------------------------------- 场景 6：推送查重与 new / append


class TestPushDedupAndAppend:
    def test_push_check_flips_after_push(self, client: TestClient) -> None:
        lines = _pam_lines()
        before = _push_check(client, lines)
        assert before == {"duplicate": False, "existing_batch": None, "matched_files": []}

        pushed = _push(client, lines)
        assert pushed["appended"] is False
        assert pushed["total_events"] == 7

        after = _push_check(client, lines)
        assert after["duplicate"] is True
        assert after["existing_batch"]["batch_id"] == pushed["batch_id"]
        assert after["existing_batch"]["mode"] == "push"
        assert after["matched_files"] == ["edge-node-01-auth.log"]

    def test_push_new_then_append_without_target_hits_latest(self, client: TestClient) -> None:
        lines = _pam_lines()
        _push(client, lines)
        newer = _push(client, lines, duplicate_action="new")
        assert newer["appended"] is False
        assert _table_count(IngestBatchORM) == 2

        appended = _push(client, lines, duplicate_action="append")
        assert appended["appended"] is True
        assert appended["batch_id"] == newer["batch_id"]
        assert _table_count(IngestBatchORM) == 2

    def test_push_append_with_target_accumulates_stats(self, client: TestClient) -> None:
        first = _push(client, _pam_lines(minute=16))
        assert first["total_events"] == 7
        assert first["total_alerts"] >= 1

        second = _push(
            client, _pam_lines(minute=17),
            duplicate_action="append", target_batch_id=first["batch_id"],
        )
        assert second["appended"] is True
        assert second["batch_id"] == first["batch_id"]
        assert second["total_events"] == 7

        assert _table_count(IngestBatchORM) == 1
        row = _batch_row(first["batch_id"])
        assert row.total_events == 14
        assert row.total_alerts == first["total_alerts"] + second["total_alerts"]

    def test_push_append_unknown_target_is_404(self, client: TestClient) -> None:
        response = client.post(
            "/api/v1/ingest/push",
            json=_push_payload(
                _pam_lines(), duplicate_action="append", target_batch_id="bat_nonexistent"
            ),
        )
        assert response.status_code == 404
        assert "批次不存在" in response.json()["detail"]
        assert _table_count(IngestBatchORM) == 0
