"""三期服务层测试：SSEEventBus、IncidentGraphService、AnalystService、ReportService、ReplayService。

基础设施：每测试独立临时 SQLite WAL 库（``set_engine`` 注入全局默认引擎），
LLM 一律经 monkeypatch / 离线 Settings 控制，不触真实网络。
"""

from __future__ import annotations

import asyncio
import json
import threading
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path

import httpx
import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.database import create_db_engine, get_session_factory, init_db, set_engine
from app.core.sse import SSEEventBus
from app.repositories.orm_models import AlertORM, IncidentORM, IngestBatchORM, NormalizedEventORM
from app.services.analyst_service import AnalystService
from app.services.graph_service import GRAPH_CATEGORIES, IncidentGraphService
from app.services.replay_service import ReplayService
from app.services.report_service import ReportService

REPO_ROOT = Path(__file__).resolve().parents[2]
RULES_DIR = REPO_ROOT / "backend" / "rules"
SCENARIOS_DIR = REPO_ROOT / "datasets" / "scenarios"


# --------------------------------------------------------------------------- 通用工具


@pytest.fixture
def engine(tmp_path: Path):
    """独立临时库并接管全局默认引擎（session factory 由 ``get_session_factory`` 惰性重建）。"""
    db_engine = create_db_engine(f"sqlite:///{tmp_path / 'services.db'}")
    init_db(db_engine)
    set_engine(db_engine)
    yield db_engine
    set_engine(None)
    db_engine.dispose()


def _make_replay_service(event_bus: SSEEventBus | None = None) -> ReplayService:
    return ReplayService(
        session_factory=get_session_factory(),
        rules_dir=str(RULES_DIR),
        datasets_dir=str(SCENARIOS_DIR),
        event_bus=event_bus,
    )


def _run_replay(scenario_id: str, speed: int = 0) -> dict:
    """在事件循环内跑一次回放（publish_sync 需要运行中的 loop 投递）。"""

    async def drive():
        service = _make_replay_service()
        return service.start_replay(scenario_id, speed=speed)

    return asyncio.run(drive())


def _offline_settings(**overrides) -> Settings:
    """离线确定性配置：显式空 API Key，杜绝 .env / 环境变量串扰。"""
    base = {
        "llm_api_key": "",
        "llm_base_url": "http://127.0.0.1:9/v1",
        "llm_model": "test-model",
        "llm_timeout": 1,
        "rules_dir": str(RULES_DIR),
        "datasets_dir": str(SCENARIOS_DIR),
    }
    base.update(overrides)
    return Settings(_env_file=None, **base)


class _Color(str, Enum):
    RED = "red"


# --------------------------------------------------------------------------- 1. SSEEventBus


class TestSSEEventBus:
    def test_format_sse_frame_with_datetime_and_enum(self):
        frame = SSEEventBus.format_sse(
            "alert_created",
            {"alert_id": "alt_1", "ts": datetime(2026, 1, 2, 3, 4, 5), "sev": _Color.RED},
        )
        assert frame.startswith("event: alert_created\ndata: ")
        assert frame.endswith("\n\n")
        payload = json.loads(frame.split("data: ", 1)[1].strip())
        assert payload["alert_id"] == "alt_1"
        assert payload["ts"] == "2026-01-02T03:04:05"
        assert payload["sev"] == "red"

    def test_format_sse_preserves_non_ascii(self):
        frame = SSEEventBus.format_sse("incident_updated", {"title": "SSH 暴力破解"})
        assert "SSH 暴力破解" in frame  # ensure_ascii=False

    def test_publish_broadcasts_to_all_subscribers(self):
        bus = SSEEventBus()

        async def scenario():
            consumed: list[list[dict]] = [[], []]

            async def drain(index: int, agen):
                async for item in agen:
                    consumed[index].append(item)

            streams = [bus.subscribe(), bus.subscribe()]

            tasks = [
                asyncio.create_task(drain(0, streams[0])),
                asyncio.create_task(drain(1, streams[1])),
            ]
            await asyncio.sleep(0)
            assert bus.subscriber_count == 2

            await bus.publish("replay_progress", {"processed_lines": 7})
            await bus.publish("alert_created", {"alert_id": "alt_x"})
            while len(consumed[0]) < 2 or len(consumed[1]) < 2:
                await asyncio.sleep(0.01)

            assert consumed[0] == consumed[1]
            assert [item["event"] for item in consumed[0]] == ["replay_progress", "alert_created"]
            assert consumed[0][1]["data"] == {"alert_id": "alt_x"}

            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            for stream in streams:
                await stream.aclose()  # 消费方断开 → finally 自动清理订阅队列
            assert bus.subscriber_count == 0

        asyncio.run(scenario())

    def test_subscriber_cleanup_on_aclose(self):
        bus = SSEEventBus()

        async def scenario():
            agen = bus.subscribe()
            await bus.publish("ping", {"n": 1})
            item = await agen.__anext__()
            assert item == {"event": "ping", "data": {"n": 1}}
            assert bus.subscriber_count == 1
            await agen.aclose()  # 模拟 SSE 连接断开，生成器 finally 自动移除队列
            assert bus.subscriber_count == 0

        asyncio.run(scenario())

    def test_publish_sync_from_worker_thread(self):
        bus = SSEEventBus()
        worker_joined = threading.Event()

        async def scenario():
            agen = bus.subscribe()

            def worker():
                bus.publish_sync("replay_completed", {"batch_id": "bat_1"})
                worker_joined.set()

            thread = threading.Thread(target=worker)
            thread.start()
            item = await asyncio.wait_for(agen.__anext__(), timeout=2)
            thread.join(timeout=2)
            assert item["event"] == "replay_completed"
            assert item["data"] == {"batch_id": "bat_1"}
            await agen.aclose()

        asyncio.run(scenario())
        assert worker_joined.is_set()
        assert bus.subscriber_count == 0

    def test_publish_sync_drops_closed_loop(self):
        bus = SSEEventBus()

        async def register():
            return bus.subscribe()

        loop = asyncio.new_event_loop()
        loop.run_until_complete(register())
        assert bus.subscriber_count == 1
        loop.close()
        bus.publish_sync("orphan", {})  # loop 已关闭：静默丢弃并移除失效订阅者
        assert bus.subscriber_count == 0

    def test_heartbeat_timeout_keeps_subscription_alive(self):
        bus = SSEEventBus()

        async def scenario():
            agen = bus.subscribe(heartbeat_seconds=0.03)
            # 连续两次心跳超时不得关闭生成器或注销订阅者
            assert await agen.__anext__() is None
            assert await agen.__anext__() is None
            assert bus.subscriber_count == 1
            await bus.publish("alert_created", {"alert_id": "alt_after_hb"})
            item = await agen.__anext__()
            assert item == {"event": "alert_created", "data": {"alert_id": "alt_after_hb"}}
            await agen.aclose()
            assert bus.subscriber_count == 0

        asyncio.run(scenario())


# --------------------------------------------------------------------------- 2. IncidentGraphService


class TestIncidentGraphService:
    @pytest.fixture
    def replayed(self, engine):
        """两套攻击剧本各跑一次（speed=0），返回 scenario_id → 会话信息。"""
        return {
            scenario_id: _run_replay(scenario_id)
            for scenario_id in ("scenario_intrusion_privacy", "scenario_stealth_privacy")
        }

    def _single_incident(self, session: Session, batch_id: str) -> IncidentORM:
        rows = session.scalars(select(IncidentORM).where(IncidentORM.batch_id == batch_id)).all()
        assert len(rows) == 1
        return rows[0]

    def test_intrusion_graph_nodes_links_categories(self, engine, replayed):
        with Session(engine) as session:
            incident = self._single_incident(
                session, replayed["scenario_intrusion_privacy"]["batch_id"]
            )
            graph = IncidentGraphService(session).build_graph(incident.incident_id)

        assert graph["incident_id"] == incident.incident_id
        assert graph["categories"] == [dict(c) for c in GRAPH_CATEGORIES]

        by_category: dict[str, list[dict]] = {}
        for node in graph["nodes"]:
            by_category.setdefault(node["category"], []).append(node)
            assert node["id"] == f"{node['category']}:{node['name']}"
        assert "185.220.101.45" in {n["name"] for n in by_category["ip"]}
        assert "alice" in {n["name"] for n in by_category["user"]}
        assert "python3" in {n["name"] for n in by_category["process"]}
        file_names = {n["name"] for n in by_category["file"]}
        assert "/home/alice/.ssh/id_rsa" in file_names
        assert any(name.startswith("/home/alice/Documents/") for name in file_names)
        assert not by_category.get("device")  # 入侵剧本不含设备节点

        labels = {link["label"] for link in graph["links"]}
        assert {"SSH 爆破", "SSH 登录", "sudo 提权", "越权读取"} <= labels
        for link in graph["links"]:
            assert link["value"] >= 1
            assert link["alert_ids"]

    def test_stealth_graph_has_device_nodes(self, engine, replayed):
        with Session(engine) as session:
            incident = self._single_incident(
                session, replayed["scenario_stealth_privacy"]["batch_id"]
            )
            graph = IncidentGraphService(session).build_graph(incident.incident_id)

        by_category: dict[str, list[dict]] = {}
        for node in graph["nodes"]:
            by_category.setdefault(node["category"], []).append(node)
        assert {"/dev/video0", "/dev/snd/pcmC0D0c"} <= {n["name"] for n in by_category["device"]}
        assert "设备访问" in {link["label"] for link in graph["links"]}
        assert any(n["risk_domain"] == "privacy" for n in graph["nodes"])

    def test_node_ids_and_event_ids_deduplicated(self, engine, replayed):
        with Session(engine) as session:
            incident = self._single_incident(
                session, replayed["scenario_intrusion_privacy"]["batch_id"]
            )
            graph = IncidentGraphService(session).build_graph(incident.incident_id)

        node_ids = [node["id"] for node in graph["nodes"]]
        assert len(node_ids) == len(set(node_ids))
        for node in graph["nodes"]:
            assert len(node["event_ids"]) == len(set(node["event_ids"])), (
                f"{node['id']} 的 event_ids 未去重"
            )
            assert node["value"] == len(node["event_ids"]) >= 1

    def test_unknown_incident_raises_lookup_error(self, engine):
        with Session(engine) as session:
            with pytest.raises(LookupError):
                IncidentGraphService(session).build_graph("inc_missing")


# --------------------------------------------------------------------------- 3. AnalystService


class TestAnalystService:
    @pytest.fixture
    def incident_ctx(self, engine):
        """独立库回放 intrusion 剧本，返回 (session, incident_id)。"""
        info = _run_replay("scenario_intrusion_privacy")
        session = Session(engine)
        incident = session.scalars(
            select(IncidentORM).where(IncidentORM.batch_id == info["batch_id"])
        ).one()
        yield session, incident.incident_id
        session.close()

    def test_no_api_key_degrades_to_template_and_persists(self, incident_ctx):
        session, incident_id = incident_ctx
        svc = AnalystService(session, settings=_offline_settings())
        result = svc.analyze_incident(incident_id)

        assert result["analysis_source"] == "template_fallback"
        assert result["model"] is None
        assert "未配置 LLM 凭据" in result["degraded_reason"]

        md = result["markdown"]
        for heading in (
            "## 1. 事件定性与威胁等级",
            "## 2. 攻击与隐私侵犯链路复盘",
            "## 3. 潜在影响评估",
            "## 4. 分层处置与加固建议",
        ):
            assert heading in md
        assert "立即处置（止血）" in md and "加固建议" in md

        row = session.scalars(
            select(IncidentORM).where(IncidentORM.incident_id == incident_id)
        ).one()
        session.refresh(row)
        assert row.analysis_source == "template_fallback"
        assert row.analysis_markdown == md

    def test_llm_timeout_degrades_with_reason(self, incident_ctx, monkeypatch):
        session, incident_id = incident_ctx

        def boom(*args, **kwargs):
            raise httpx.ReadTimeout("simulated timeout")

        monkeypatch.setattr(httpx, "Client", boom)
        svc = AnalystService(session, settings=_offline_settings(llm_api_key="sk-test"))
        result = svc.analyze_incident(incident_id)

        assert result["analysis_source"] == "template_fallback"
        assert result["degraded_reason"]
        assert "simulated timeout" in result["degraded_reason"]

    def test_llm_http_500_degrades_with_reason(self, incident_ctx, monkeypatch):
        session, incident_id = incident_ctx

        class FailingClient:
            def __init__(self, *args, **kwargs):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def post(self, url, **kwargs):
                return httpx.Response(500, request=httpx.Request("POST", url))

        monkeypatch.setattr(httpx, "Client", FailingClient)
        svc = AnalystService(session, settings=_offline_settings(llm_api_key="sk-test"))
        result = svc.analyze_incident(incident_id)

        assert result["analysis_source"] == "template_fallback"
        assert "非 200" in result["degraded_reason"]
        assert "500" in result["degraded_reason"]

    def test_llm_success_returns_openai_compatible_and_persists(self, incident_ctx, monkeypatch):
        session, incident_id = incident_ctx
        llm_markdown = "## 1. 事件定性\n大模型结论：主机已失陷，需立即隔离取证。"
        captured: dict = {}

        class FakeResponse:
            status_code = 200

            def json(self):
                return {"choices": [{"message": {"content": llm_markdown}}]}

        class OkClient:
            def __init__(self, *args, **kwargs):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def post(self, url, json=None, headers=None, **kwargs):
                captured["url"] = url
                captured["payload"] = json
                captured["headers"] = headers
                return FakeResponse()

        monkeypatch.setattr(httpx, "Client", OkClient)
        svc = AnalystService(session, settings=_offline_settings(llm_api_key="sk-live"))
        result = svc.analyze_incident(incident_id)

        assert result["analysis_source"] == "openai_compatible"
        assert result["markdown"] == llm_markdown
        assert result["model"] == "test-model"
        assert result["degraded_reason"] is None
        assert captured["url"].endswith("/chat/completions")
        assert captured["headers"]["Authorization"] == "Bearer sk-live"
        assert [m["role"] for m in captured["payload"]["messages"]] == ["system", "user"]
        assert captured["payload"]["model"] == "test-model"

        row = session.scalars(
            select(IncidentORM).where(IncidentORM.incident_id == incident_id)
        ).one()
        session.refresh(row)
        assert row.analysis_source == "openai_compatible"
        assert row.analysis_markdown == llm_markdown

    def test_unknown_incident_raises_lookup_error(self, engine):
        with Session(engine) as session:
            svc = AnalystService(session, settings=_offline_settings())
            with pytest.raises(LookupError):
                svc.analyze_incident("inc-nope")


# --------------------------------------------------------------------------- 4. ReportService


class TestReportService:
    def test_export_markdown_and_html_for_data_batch(self, engine):
        info = _run_replay("scenario_intrusion_privacy")
        with Session(engine) as session:
            incident = session.scalars(
                select(IncidentORM).where(IncidentORM.batch_id == info["batch_id"])
            ).one()
            first_alert = session.scalars(
                select(AlertORM).where(AlertORM.incident_id == incident.incident_id)
            ).first()
            first_alert_title = first_alert.title
            from app.repositories.alert_repo import AlertRepository

            evidence_events = AlertRepository(session).get_evidence_events(first_alert.alert_id)
            raw_log = evidence_events[0].raw_log.strip()

            report = ReportService(session)
            md, md_media, md_name = report.export_report("markdown", batch_id=info["batch_id"])
            html, html_media, html_name = report.export_report("HTML", batch_id=info["batch_id"])

        assert "综合安全评分" in md and "/ 100" in md
        assert incident.title in md
        assert first_alert_title in md
        assert raw_log[:40] in md  # 证据日志原文进入报告
        assert "处置" in md or "加固" in md
        assert md_media.startswith("text/markdown") and md_name.endswith(".md")

        assert "@media print" in html
        assert "综合安全评分" in html
        assert incident.title in html
        assert html_media.startswith("text/html") and html_name.endswith(".html")

    def test_export_single_incident_report(self, engine):
        info = _run_replay("scenario_stealth_privacy")
        with Session(engine) as session:
            incident = session.scalars(
                select(IncidentORM).where(IncidentORM.batch_id == info["batch_id"])
            ).one()
            content, media_type, filename = ReportService(session).export_report(
                "markdown", incident_id=incident.incident_id
            )
        assert incident.title in content
        assert f"事件：{incident.title}" in content
        assert media_type.startswith("text/markdown") and filename.endswith(".md")

    def test_empty_database_reports_zero_alert_baseline(self, engine):
        with Session(engine) as session:
            md, _, _ = ReportService(session).export_report("markdown")
            html, _, _ = ReportService(session).export_report("html")
        assert "零告警安全基线结论" in md
        assert "零告警安全基线结论" in html
        assert "100" in md  # 空库即满分安全基线

    def test_invalid_format_raises_value_error(self, engine):
        with Session(engine) as session:
            with pytest.raises(ValueError):
                ReportService(session).export_report("pdf")

    def test_unknown_incident_raises_lookup_error(self, engine):
        with Session(engine) as session:
            with pytest.raises(LookupError):
                ReportService(session).export_report("markdown", incident_id="inc-nope")


# --------------------------------------------------------------------------- 5. ReplayService


class TestReplayService:
    def test_list_scenarios(self, engine):
        scenarios = _make_replay_service().list_scenarios()
        assert [s["scenario_id"] for s in scenarios] == [
            "scenario_intrusion_privacy",
            "scenario_normal_baseline",
            "scenario_stealth_privacy",
        ]
        assert all(s["platform"] == "linux" for s in scenarios)
        baseline = next(s for s in scenarios if s["scenario_id"] == "scenario_normal_baseline")
        assert baseline["is_baseline"] is True
        intrusion = next(s for s in scenarios if s["scenario_id"] == "scenario_intrusion_privacy")
        assert intrusion["is_baseline"] is False

    def test_speed_zero_replay_ingests_alerts_incidents_and_broadcasts(self, engine):
        bus = SSEEventBus()

        async def scenario():
            agen = bus.subscribe()
            received: list[dict] = []

            async def consume():
                async for item in agen:
                    received.append(item)

            task = asyncio.create_task(consume())
            await asyncio.sleep(0)
            service = _make_replay_service(event_bus=bus)
            info = service.start_replay("scenario_intrusion_privacy", speed=0)
            deadline = asyncio.get_running_loop().time() + 5
            while asyncio.get_running_loop().time() < deadline:
                if any(r["event"] == "replay_completed" for r in received):
                    break
                await asyncio.sleep(0.02)
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
            return info, received

        info, received = asyncio.run(scenario())

        assert info["status"] == "completed"
        assert info["total_lines"] == info["processed_lines"] > 0

        events = [r["event"] for r in received]
        assert "replay_completed" in events
        assert "alert_created" in events
        assert "replay_progress" in events
        completion = next(r for r in received if r["event"] == "replay_completed")["data"]
        assert completion["batch_id"] == info["batch_id"]
        assert completion["total_events"] == info["total_lines"]
        assert completion["total_alerts"] > 0
        assert completion["total_incidents"] == 1

        with Session(engine) as session:
            stored_events = session.execute(
                select(func.count()).select_from(NormalizedEventORM).where(
                    NormalizedEventORM.batch_id == info["batch_id"]
                )
            ).scalar_one()
            assert stored_events == info["total_lines"]

            alerts = session.scalars(
                select(AlertORM).where(AlertORM.batch_id == info["batch_id"])
            ).all()
            assert {a.rule_id for a in alerts} == {
                "SEC-001", "SEC-002", "SEC-003", "PRIV-001", "PRIV-002", "PRIV-004",
            }
            assert all(a.incident_id for a in alerts)

            incidents = session.scalars(
                select(IncidentORM).where(IncidentORM.batch_id == info["batch_id"])
            ).all()
            assert len(incidents) == 1
            assert incidents[0].severity == "critical"

            batch = session.scalars(
                select(IngestBatchORM).where(IngestBatchORM.batch_id == info["batch_id"])
            ).one()
            assert batch.status == "completed"
            assert batch.total_events == info["total_lines"]
            assert batch.total_alerts == len(alerts)

    def test_unknown_scenario_raises_lookup_error(self, engine):
        with pytest.raises(LookupError):
            _make_replay_service().start_replay("scenario_does_not_exist", speed=0)

    def test_invalid_speed_raises_value_error(self, engine):
        with pytest.raises(ValueError):
            _make_replay_service().start_replay("scenario_normal_baseline", speed=3)
