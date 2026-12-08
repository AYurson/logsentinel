"""三期 /api/v1 全量路由集成测试（FastAPI TestClient）。

隔离约定：
* 每测试独立临时 SQLite WAL 库（``set_engine(create_db_engine(tmp_path))`` + ``reset_engine()``），
  绝不触碰仓库内 ``logsentinel.db``；
* 每测试新建 FastAPI 实例（``create_app()``）+ ``TestClient`` 上下文触发完整 lifespan
  （``init_db`` + ``sync_rules_to_db``）——进程级 ReplayService 单例绑定构造期的会话工厂，
  必须随引擎切换一并重建，否则回放置身旧库；
* LLM 一律经 monkeypatch 注入离线环境变量（空 Key / 死地址），凭据泄露检查用哨兵字符串。
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import app.services.replay_service as replay_service_module
from app.core.database import create_db_engine, reset_engine, set_engine
from app.main import create_app

REPO_ROOT = Path(__file__).resolve().parents[2]
SCENARIOS_DIR = REPO_ROOT / "datasets" / "scenarios"
ANDROID_SAMPLE = REPO_ROOT / "datasets" / "android_sample" / "sample_logcat.log"

#: intrusion 剧本归一化事件总数（auth 189 + syslog 150 + auditd 30，auditd 多行合并同 serial）。
INTRUSION_TOTAL_EVENTS = 369
#: 剧本日志时间基准（UTC）：回放新建 RuleEngine 实例，cooldown 不跨测试抑制告警。
BASE_TIME = datetime(2026, 11, 14, 9, 0, 0, tzinfo=timezone.utc)


# --------------------------------------------------------------------------- 基础设施


@pytest.fixture(autouse=True)
def isolated_db(tmp_path: Path):
    """把默认引擎切到 tmp_path 临时库，测试结束释放并复位为配置默认值。"""
    engine = create_db_engine(f"sqlite:///{tmp_path / 'api_test.db'}")
    set_engine(engine)
    yield engine
    reset_engine()
    engine.dispose()


@pytest.fixture(autouse=True)
def offline_llm(monkeypatch: pytest.MonkeyPatch):
    """钉死 LOGSENTINEL_* 环境变量：无 .env 串扰、研判必走离线模板。"""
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


def _replay(client: TestClient, scenario_id: str) -> dict:
    """极速（speed=0）回放一套剧本并返回 completed 会话快照。"""
    response = client.post(
        "/api/v1/replay/start", json={"scenario_id": scenario_id, "speed": 0}
    )
    assert response.status_code == 200, response.text
    session = response.json()
    assert session["status"] == "completed"
    return session


def _synthetic_bruteforce_lines(count: int = 12) -> bytes:
    """构造可被 auth 解析器识别、且能被 SEC-001 auto 命中的合成爆破日志。"""
    lines = []
    for index in range(count):
        stamp = (BASE_TIME + timedelta(seconds=index * 3)).strftime("%b %d %H:%M:%S")
        lines.append(
            f"{stamp} ubuntu-soc sshd[{4000 + index}]: Failed password for invalid user "
            f"admin from 203.0.113.66 port {52000 + index} ssh2"
        )
    return ("\n".join(lines) + "\n").encode("utf-8")


# --------------------------------------------------------------------------- 1. 系统与能力


class TestSystemEndpoints:
    def test_health_ok(self, client: TestClient) -> None:
        response = client.get("/api/v1/health")
        assert response.status_code == 200
        payload = response.json()
        assert payload["status"] == "ok"
        assert payload["app"] == "LogSentinel"
        assert payload["database"] == "sqlite_wal"

    def test_capabilities_parsers_and_unconfigured_llm(self, client: TestClient) -> None:
        response = client.get("/api/v1/system/capabilities")
        assert response.status_code == 200
        payload = response.json()

        parsers = {item["source_type"]: item for item in payload["parsers"]}
        assert len(payload["parsers"]) == 4
        for source_type in ("auth", "syslog", "auditd"):
            assert parsers[source_type]["platform"] == "linux"
            assert parsers[source_type]["status"] == "ready"
        assert parsers["logcat"]["platform"] == "android"
        assert parsers["logcat"]["status"] == "contract_reserved"

        assert payload["llm"]["status"] == "unconfigured"
        assert payload["llm"]["model"] == "test-model"
        assert "api_key" not in json.dumps(payload)

    def test_capabilities_never_leaks_api_key(self, client: TestClient, monkeypatch) -> None:
        sentinel = "sk-SUPER-SECRET-NEVER-LEAK"
        monkeypatch.setenv("LOGSENTINEL_LLM_API_KEY", sentinel)
        response = client.get("/api/v1/system/capabilities")
        assert response.status_code == 200
        body = response.text
        assert sentinel not in body
        assert "api_key" not in body
        payload = response.json()
        assert payload["llm"]["status"] == "connected"
        assert payload["llm"]["base_url"] == "http://127.0.0.1:9/v1"

    def test_stream_events_once_sse_ping(self, client: TestClient) -> None:
        response = client.get("/api/v1/stream/events", params={"once": "true"})
        assert response.status_code == 200
        assert "text/event-stream" in response.headers["content-type"]
        assert response.headers["cache-control"] == "no-cache"
        assert ": ping" in response.text


# --------------------------------------------------------------------------- 2. 回放与仪表盘


class TestReplayAndDashboard:
    def test_list_scenarios_returns_three(self, client: TestClient) -> None:
        response = client.get("/api/v1/replay/scenarios")
        assert response.status_code == 200
        ids = [item["scenario_id"] for item in response.json()]
        assert ids == [
            "scenario_intrusion_privacy",
            "scenario_normal_baseline",
            "scenario_stealth_privacy",
        ]

    def test_replay_start_completed_with_batch(self, client: TestClient) -> None:
        session = _replay(client, "scenario_intrusion_privacy")
        assert session["batch_id"]
        assert session["scenario_id"] == "scenario_intrusion_privacy"
        assert session["speed"] == 0
        assert session["processed_lines"] == session["total_lines"] > 0

        follow_up = client.get(f"/api/v1/replay/{session['session_id']}")
        assert follow_up.status_code == 200
        assert follow_up.json()["batch_id"] == session["batch_id"]

    def test_replay_start_unknown_scenario_404(self, client: TestClient) -> None:
        response = client.post(
            "/api/v1/replay/start",
            json={"scenario_id": "scenario_not_exist", "speed": 0},
        )
        assert response.status_code == 404

    def test_replay_start_invalid_speed_422(self, client: TestClient) -> None:
        response = client.post(
            "/api/v1/replay/start",
            json={"scenario_id": "scenario_intrusion_privacy", "speed": 99},
        )
        assert response.status_code == 422

    def test_replay_session_unknown_404(self, client: TestClient) -> None:
        response = client.get("/api/v1/replay/rps_nonexistent")
        assert response.status_code == 404

    def test_dashboard_overview_intrusion_batch(self, client: TestClient) -> None:
        batch_id = _replay(client, "scenario_intrusion_privacy")["batch_id"]
        response = client.get("/api/v1/dashboard/overview", params={"batch_id": batch_id})
        assert response.status_code == 200
        overview = response.json()

        assert overview["batch_id"] == batch_id
        assert overview["total_events"] == INTRUSION_TOTAL_EVENTS
        assert overview["security_alerts"] > 0
        assert overview["privacy_alerts"] > 0
        assert overview["high_severity_incidents"] >= 1
        assert overview["security_score"] < 100
        assert overview["timeline"]
        assert overview["top_source_ips"]
        assert any(
            item["source_ip"] == "185.220.101.45" for item in overview["top_source_ips"]
        )
        assert overview["top_sensitive_resources"]
        assert overview["source_distribution"]
        ratios = sum(item["ratio"] for item in overview["source_distribution"])
        assert abs(ratios - 1.0) < 1e-6

    def test_dashboard_overview_empty_database_is_perfect(self, client: TestClient) -> None:
        response = client.get("/api/v1/dashboard/overview")
        assert response.status_code == 200
        overview = response.json()
        assert overview["security_score"] == 100
        assert overview["total_events"] == 0
        assert overview["security_alerts"] == 0
        assert overview["privacy_alerts"] == 0
        assert overview["high_severity_incidents"] == 0
        assert overview["timeline"] == []

    def test_dashboard_overview_normal_baseline_zero_alerts(self, client: TestClient) -> None:
        batch_id = _replay(client, "scenario_normal_baseline")["batch_id"]
        response = client.get("/api/v1/dashboard/overview", params={"batch_id": batch_id})
        assert response.status_code == 200
        overview = response.json()
        assert overview["security_score"] == 100
        assert overview["security_alerts"] == 0
        assert overview["privacy_alerts"] == 0
        assert overview["high_severity_incidents"] == 0


# --------------------------------------------------------------------------- 3. 事件、攻击链、图谱、研判与告警


@pytest.fixture
def intrusion_ctx(client: TestClient) -> dict:
    """回放 intrusion 剧本，返回 batch_id 与该批次唯一 Critical incident_id。"""
    batch_id = _replay(client, "scenario_intrusion_privacy")["batch_id"]
    listing = client.get("/api/v1/incidents", params={"batch_id": batch_id}).json()
    incident = next(item for item in listing["items"] if item["severity"] == "critical")
    return {"batch_id": batch_id, "incident_id": incident["incident_id"]}


class TestIncidentsAndAlerts:
    def test_list_incidents_pagination_and_filters(self, client: TestClient, intrusion_ctx) -> None:
        batch_id = intrusion_ctx["batch_id"]
        response = client.get("/api/v1/incidents", params={"batch_id": batch_id})
        assert response.status_code == 200
        page = response.json()
        assert {"items", "total", "page", "page_size"} <= set(page)
        assert page["total"] == 1
        assert page["page"] == 1

        critical = next(item for item in page["items"] if item["severity"] == "critical")
        assert critical["alert_count"] >= 6
        assert critical["rule_ids"]
        assert "SEC-001" in critical["rule_ids"]

        for params, expected in (
            ({"risk_domain": "privacy"}, True),  # CORR-001 混合链按隐私优先归域
            ({"severity": "critical"}, True),
            ({"status": "open"}, True),
            ({"severity": "low"}, False),
            ({"risk_domain": "security"}, False),
        ):
            filtered = client.get(
                "/api/v1/incidents", params={"batch_id": batch_id, **params}
            ).json()
            assert (filtered["total"] >= 1) is expected, params

    def test_incident_detail_timeline_and_evidence(
        self, client: TestClient, intrusion_ctx
    ) -> None:
        incident_id = intrusion_ctx["incident_id"]
        response = client.get(f"/api/v1/incidents/{incident_id}")
        assert response.status_code == 200
        detail = response.json()

        assert detail["incident_id"] == incident_id
        assert len(detail["alerts"]) >= 6
        stamps = [step["timestamp"] for step in detail["timeline"]]
        assert stamps and stamps == sorted(stamps)
        assert detail["evidence"]
        assert all(line["raw_log"] for line in detail["evidence"])
        assert any(line["highlights"] for line in detail["evidence"])
        evidence_stamps = [line["timestamp"] for line in detail["evidence"]]
        assert evidence_stamps == sorted(evidence_stamps)

    def test_incident_detail_unknown_404(self, client: TestClient) -> None:
        response = client.get("/api/v1/incidents/inc_nonexistent")
        assert response.status_code == 404

    def test_incident_graph_nodes_links_categories(
        self, client: TestClient, intrusion_ctx
    ) -> None:
        incident_id = intrusion_ctx["incident_id"]
        response = client.get(f"/api/v1/incidents/{incident_id}/graph")
        assert response.status_code == 200
        graph = response.json()

        assert len(graph["nodes"]) >= 3
        assert len(graph["links"]) >= 2
        assert len(graph["categories"]) == 5
        assert {c["name"] for c in graph["categories"]} == {
            "ip", "user", "process", "file", "device"
        }
        assert "185.220.101.45" in {node["name"] for node in graph["nodes"]}

    def test_incident_graph_unknown_404(self, client: TestClient) -> None:
        response = client.get("/api/v1/incidents/inc_nonexistent/graph")
        assert response.status_code == 404

    def test_patch_incident_status_persists(self, client: TestClient, intrusion_ctx) -> None:
        incident_id = intrusion_ctx["incident_id"]
        response = client.patch(
            f"/api/v1/incidents/{incident_id}/status", json={"status": "confirmed"}
        )
        assert response.status_code == 200
        assert response.json()["status"] == "confirmed"

        detail = client.get(f"/api/v1/incidents/{incident_id}")
        assert detail.status_code == 200
        assert detail.json()["status"] == "confirmed"

    def test_patch_incident_status_invalid_400(self, client: TestClient, intrusion_ctx) -> None:
        response = client.patch(
            f"/api/v1/incidents/{intrusion_ctx['incident_id']}/status",
            json={"status": "not-a-status"},
        )
        assert response.status_code == 422  # Literal 白名单在 Schema 层拦截

    def test_patch_incident_status_unknown_404(self, client: TestClient) -> None:
        response = client.patch(
            "/api/v1/incidents/inc_nonexistent/status", json={"status": "confirmed"}
        )
        assert response.status_code == 404

    def test_analyze_falls_back_to_template_and_persists(
        self, client: TestClient, intrusion_ctx
    ) -> None:
        incident_id = intrusion_ctx["incident_id"]
        response = client.post(f"/api/v1/incidents/{incident_id}/analyze")
        assert response.status_code == 200
        analysis = response.json()
        assert analysis["analysis_source"] == "template_fallback"
        assert analysis["degraded_reason"]

        markdown = analysis["markdown"]
        for heading in (
            "## 1. 事件定性与威胁等级",
            "## 2. 攻击与隐私侵犯链路复盘",
            "## 3. 潜在影响评估",
            "## 4. 分层处置与加固建议",
        ):
            assert heading in markdown

        detail = client.get(f"/api/v1/incidents/{incident_id}").json()
        assert detail["analysis_source"] == "template_fallback"
        assert detail["analysis_markdown"] == markdown

    def test_analyze_unknown_incident_404(self, client: TestClient) -> None:
        response = client.post("/api/v1/incidents/inc_nonexistent/analyze")
        assert response.status_code == 404

    def test_list_alerts_paginated(self, client: TestClient, intrusion_ctx) -> None:
        batch_id = intrusion_ctx["batch_id"]
        response = client.get("/api/v1/alerts", params={"batch_id": batch_id})
        assert response.status_code == 200
        page = response.json()
        assert page["total"] >= 6
        assert page["items"]
        alert = page["items"][0]
        assert {"alert_id", "rule_id", "title", "risk_domain", "severity"} <= set(alert)

        security_only = client.get(
            "/api/v1/alerts", params={"batch_id": batch_id, "risk_domain": "security"}
        ).json()
        assert security_only["items"]
        assert all(a["risk_domain"] == "security" for a in security_only["items"])


# --------------------------------------------------------------------------- 4. 日志检索与规则管理


class TestLogsAndRules:
    def test_logs_search_pagination_and_bruteforce_ip(
        self, client: TestClient, intrusion_ctx
    ) -> None:
        batch_id = intrusion_ctx["batch_id"]
        params = {
            "batch_id": batch_id,
            "source_type": "auth",
            "q": "185.220.101.45",
            "page": 1,
            "page_size": 10,
        }
        response = client.get("/api/v1/logs", params=params)
        assert response.status_code == 200
        page = response.json()
        assert page["total"] >= 10
        assert len(page["items"]) == 10
        assert page["page"] == 1 and page["page_size"] == 10
        for item in page["items"]:
            assert item["source_type"] == "auth"
            haystack = (item["raw_log"] or "") + (item["source_ip"] or "")
            assert "185.220.101.45" in haystack

        second = client.get("/api/v1/logs", params={**params, "page": 2}).json()
        first_ids = {item["event_id"] for item in page["items"]}
        assert not first_ids & {item["event_id"] for item in second["items"]}

    def test_rules_lists_thirteen_with_hit_count(self, client: TestClient) -> None:
        response = client.get("/api/v1/rules")
        assert response.status_code == 200
        rules = response.json()
        assert len(rules) == 13
        assert all(rule["hit_count"] is not None for rule in rules)
        assert {"SEC-001", "PRIV-005", "CORR-001", "ANDR-001"} <= {
            rule["rule_id"] for rule in rules
        }

    def test_patch_rule_enabled_and_threshold_persist(self, client: TestClient) -> None:
        response = client.patch("/api/v1/rules/SEC-001", json={"enabled": False, "threshold": 8})
        assert response.status_code == 200
        assert response.json()["enabled"] is False
        assert response.json()["threshold"] == 8

        rules = client.get("/api/v1/rules").json()
        sec001 = next(rule for rule in rules if rule["rule_id"] == "SEC-001")
        assert sec001["enabled"] is False
        assert sec001["threshold"] == 8

    def test_patch_rule_unknown_404(self, client: TestClient) -> None:
        response = client.patch("/api/v1/rules/RULE-XXX", json={"enabled": False})
        assert response.status_code == 404


# --------------------------------------------------------------------------- 5. 上传、上报、批次与报告导出


class TestIngestBatchesReports:
    def test_ingest_upload_auto_detect_real_scenario_file(self, client: TestClient) -> None:
        path = SCENARIOS_DIR / "scenario_normal_baseline" / "auth.log"
        with path.open("rb") as handle:
            response = client.post(
                "/api/v1/ingest/upload",
                files={"files": ("auth.log", handle, "text/plain")},
                data={"source_type": "auto", "batch_name": "api-upload-baseline"},
            )
        assert response.status_code == 200
        result = response.json()
        assert result["batch_id"]
        assert result["total_events"] > 0
        assert len(result["files"]) == 1
        entry = result["files"][0]
        assert entry["filename"] == "auth.log"
        assert entry["source_type"] == "auth"
        assert entry["lines"] == 100
        assert entry["parsed"] > 0
        assert entry["skipped"] == entry["lines"] - entry["parsed"]

    def test_ingest_upload_auto_detect_synthetic_bruteforce_alerts(self, client: TestClient) -> None:
        response = client.post(
            "/api/v1/ingest/upload",
            files={"files": ("brute.log", _synthetic_bruteforce_lines(), "text/plain")},
            data={"source_type": "auto"},
        )
        assert response.status_code == 200
        result = response.json()
        assert result["files"][0]["source_type"] == "auth"
        assert result["total_events"] == 12
        assert result["total_alerts"] >= 1

        alerts = client.get(
            "/api/v1/alerts", params={"batch_id": result["batch_id"]}
        ).json()
        assert any(alert["rule_id"] == "SEC-001" for alert in alerts["items"])

    def test_ingest_upload_unrecognizable_content_and_filename_400(
        self, client: TestClient
    ) -> None:
        response = client.post(
            "/api/v1/ingest/upload",
            files={"files": ("weird.bin", b"hello world\nthis is not a log\n", "application/octet-stream")},
            data={"source_type": "auto"},
        )
        assert response.status_code == 400
        assert "无法识别日志格式" in response.json()["detail"]

    def test_ingest_push_android_logcat_two_alerts(self, client: TestClient) -> None:
        lines = ANDROID_SAMPLE.read_text(encoding="utf-8").splitlines()
        response = client.post(
            "/api/v1/ingest/push",
            json={
                "platform": "android",
                "source_type": "logcat",
                "host": "pixel-6",
                "lines": lines,
            },
        )
        assert response.status_code == 200
        result = response.json()
        assert result["total_events"] == 41
        assert result["total_alerts"] == 2  # 二期 Android 接口直通 ANDR-001

        alerts = client.get(
            "/api/v1/alerts", params={"batch_id": result["batch_id"]}
        ).json()
        assert {alert["rule_id"] for alert in alerts["items"]} == {"ANDR-001"}

    def test_batches_list_then_delete_and_second_delete_404(self, client: TestClient) -> None:
        batch_id = _replay(client, "scenario_normal_baseline")["batch_id"]

        listing = client.get("/api/v1/batches")
        assert listing.status_code == 200
        batches = listing.json()
        assert batch_id in [item["batch_id"] for item in batches]
        target = next(item for item in batches if item["batch_id"] == batch_id)
        assert target["mode"] == "replay"
        assert target["status"] == "completed"
        assert target["total_events"] > 0

        deletion = client.delete(f"/api/v1/batches/{batch_id}")
        assert deletion.status_code == 200
        assert deletion.json() == {"deleted": True, "batch_id": batch_id}

        remaining = client.get("/api/v1/batches").json()
        assert batch_id not in [item["batch_id"] for item in remaining]
        assert client.delete(f"/api/v1/batches/{batch_id}").status_code == 404

    def test_reports_export_markdown_and_html(self, client: TestClient) -> None:
        batch_id = _replay(client, "scenario_intrusion_privacy")["batch_id"]

        md = client.get("/api/v1/reports/export", params={"format": "markdown", "batch_id": batch_id})
        assert md.status_code == 200
        disposition = md.headers["content-disposition"]
        assert "attachment" in disposition and disposition.endswith('.md"')
        assert "安全与隐私审计报告" in md.text
        assert "SSH" in md.text  # 告警标题进入报告

        html = client.get("/api/v1/reports/export", params={"format": "html", "batch_id": batch_id})
        assert html.status_code == 200
        disposition = html.headers["content-disposition"]
        assert "attachment" in disposition and disposition.endswith('.html"')
        assert "<html" in html.text.lower()
        assert "综合安全评分" in html.text
        assert "SSH" in html.text

    def test_reports_export_invalid_format_400(self, client: TestClient) -> None:
        response = client.get("/api/v1/reports/export", params={"format": "pdf"})
        assert response.status_code == 400
        assert "不支持的导出格式" in response.json()["detail"]
