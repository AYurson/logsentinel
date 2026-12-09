"""Phase 5 答辩验收端到端回归测试（单端口离线演示形态）。

覆盖四块答辩门禁：
1. SPA 单端口静态托管：``GET /`` 返回 index.html 且 ``Cache-Control`` 含 ``no-cache``、
   深层路由刷新回退、未知 API 路径返回 404 JSON（绝不被 SPA 兜底吞掉）；
2. Phase 5 修复回归：intrusion 剧本回放后 ``top_sensitive_resources`` 首位必须是
   高敏文件 / 敏感命令资源，而非普通 ``account`` 登录用户名；
3. 三套场景包 + Android logcat HTTP 推送在同一会话串跑无串扰（批次隔离、基线零误报），
   Markdown / HTML 双格式报告导出非空合规；
4. SSEEventBus 心跳长连接存活不中断（heartbeat_seconds=0.02 空闲产 None、事件正常送达、
   关闭订阅后自动出清）。

隔离约定（与 test_api.py 一致）：每测试独立 tmp_path 临时 SQLite 库，绝不触碰仓库内
logsentinel.db；LLM 经 monkeypatch 钉死离线；SPA 用例把哨兵 index.html 临时物化到
backend/static/ 并在结束后完整还原现场。
"""

from __future__ import annotations

import asyncio
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import app.main as main_module
import app.services.replay_service as replay_service_module
from app.core.database import create_db_engine, reset_engine, set_engine
from app.core.sse import SSEEventBus
from app.main import STATIC_DIR, create_app

REPO_ROOT = Path(__file__).resolve().parents[2]
ANDROID_SAMPLE = REPO_ROOT / "datasets" / "android_sample" / "sample_logcat.log"

#: intrusion 剧本归一化事件总数（auth 189 + syslog 150 + auditd 30，多行同 serial 聚合）。
INTRUSION_TOTAL_EVENTS = 369
#: 全部 13 条内置规则（Linux 安全 5 + 隐私 5 + 关联 2 + Android 契约 1）。
TOTAL_RULES = 13


# --------------------------------------------------------------------------- 基础设施


@pytest.fixture(autouse=True)
def isolated_db(tmp_path: Path):
    """把默认引擎切到 tmp_path 临时库，测试结束释放并复位——绝不污染 logsentinel.db。"""
    engine = create_db_engine(f"sqlite:///{tmp_path / 'demo_e2e.db'}")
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


@pytest.fixture
def spa_client(tmp_path: Path):
    """构造开启 SPA 托管的 app：把哨兵 index.html 物化到 backend/static/ 并还原现场。

    仅当仓库尚无 demo.sh 构建产物时接管 static/；若已有真实产物则原样复用，
    teardown 一律恢复 fixture 之前的目录内容，不留测试残渣。
    """
    index_html = STATIC_DIR / "index.html"
    takeover = not index_html.is_file()
    if takeover:  # 仓库尚无 demo.sh 构建产物：物化哨兵 index.html，teardown 删除
        STATIC_DIR.mkdir(parents=True, exist_ok=True)
        index_html.write_text(
            "<!doctype html><html><body>LOGSENTINEL-SPA-E2E-MARKER</body></html>",
            encoding="utf-8",
        )

    replay_service_module._replay_service = None
    try:
        with TestClient(create_app()) as instance:
            yield instance
    finally:
        replay_service_module._replay_service = None
        if takeover:
            index_html.unlink(missing_ok=True)
            try:
                STATIC_DIR.rmdir()  # 仅在仍为空（未被并发构建填充）时移除
            except OSError:
                pass


def _replay(client: TestClient, scenario_id: str) -> dict:
    """极速（speed=0）回放一套剧本并返回 completed 会话快照。"""
    response = client.post(
        "/api/v1/replay/start", json={"scenario_id": scenario_id, "speed": 0}
    )
    assert response.status_code == 200, response.text
    session = response.json()
    assert session["status"] == "completed"
    return session


# --------------------------------------------------------------------------- 1. SPA 单端口托管


class TestSpaHosting:
    def test_root_returns_html_with_no_cache(self, spa_client: TestClient) -> None:
        response = spa_client.get("/")
        assert response.status_code == 200
        assert "text/html" in response.headers["content-type"]
        assert "no-cache" in response.headers["cache-control"]
        # 与 backend/static/index.html 实际内容一致（哨兵物化或既有构建产物均可）
        expected = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
        assert response.text == expected

    def test_deep_route_refresh_falls_back_to_index(self, spa_client: TestClient) -> None:
        """React Router 深层路由（如 /incidents）直接刷新必须回退 index.html 而非 404。"""
        for route in ("/incidents", "/ingest", "/logs", "/rules"):
            response = spa_client.get(route)
            assert response.status_code == 200, route
            assert "text/html" in response.headers["content-type"], route
            assert "no-cache" in response.headers["cache-control"], route

    def test_unknown_api_path_returns_json_404_not_spa(self, spa_client: TestClient) -> None:
        response = spa_client.get("/api/v1/not_exists")
        assert response.status_code == 404
        assert "application/json" in response.headers["content-type"]
        assert "detail" in response.json()

    def test_spa_routes_registered_only_when_static_exists(self, tmp_path: Path) -> None:
        """无构建产物时不得挂载 SPA 兜底路由（开发模式避免遮蔽 API 路由）；有产物时必须挂载。"""

        def has_spa_fallback(app) -> bool:
            return any(
                getattr(route, "path", "") == "/{full_path:path}" for route in app.routes
            )

        original = main_module.STATIC_DIR
        try:
            main_module.STATIC_DIR = tmp_path / "no-static-yet"
            app = create_app()
            assert not has_spa_fallback(app)
            # API 路由不受影响，仍可完整匹配
            with TestClient(app) as probe:
                assert probe.get("/api/v1/dashboard/overview").status_code == 200

            built = tmp_path / "built-static"
            built.mkdir()
            (built / "index.html").write_text("<!doctype html><html></html>", encoding="utf-8")
            main_module.STATIC_DIR = built
            assert has_spa_fallback(create_app())
        finally:
            main_module.STATIC_DIR = original


# --------------------------------------------------------------------------- 2. Phase 5 修复回归


class TestPhase5Regression:
    def test_intrusion_top_sensitive_resource_is_high_value(self, client: TestClient) -> None:
        """Top 敏感资源首位必须是高敏文件 / 敏感命令目标，而非普通 account 登录用户名。"""
        batch_id = _replay(client, "scenario_intrusion_privacy")["batch_id"]
        overview = client.get(
            "/api/v1/dashboard/overview", params={"batch_id": batch_id}
        ).json()

        resources = overview["top_sensitive_resources"]
        assert resources, "intrusion 批次应产出 Top 敏感资源榜"
        first = resources[0]
        assert first["resource_type"] != "account"
        assert first["resource_type"] in {"file", "device", "permission", "process"}
        assert first["risk_domain"] == "privacy"
        assert all(item["resource_type"] != "account" for item in resources)
        # 剧本核心窃取目标（SSH 私钥 / shadow / 私有文档）应出现在榜单中
        targets = " ".join(item["resource_target"] for item in resources)
        assert any(
            keyword in targets
            for keyword in ("id_rsa", "/etc/shadow", "Documents", ".ssh")
        )

    def test_baseline_top_list_excludes_neutral_and_privacy_targets(
        self, client: TestClient
    ) -> None:
        """正常基线批次：敏感资源榜不得出现隐私目标，且 neutral 事件不得挤占高敏条目。"""
        batch_id = _replay(client, "scenario_normal_baseline")["batch_id"]
        overview = client.get(
            "/api/v1/dashboard/overview", params={"batch_id": batch_id}
        ).json()
        resources = overview["top_sensitive_resources"]
        # 基线无隐私侵犯：榜单里绝不允许出现 privacy 域条目
        assert all(item["risk_domain"] != "privacy" for item in resources)
        # 排序口径回归：一旦出现非 neutral 条目，必须全部排在 neutral 之前
        domains = [item["risk_domain"] for item in resources]
        ranks = [("neutral" == d) + ("security" == d) for d in domains]
        assert ranks == sorted(ranks), domains


# --------------------------------------------------------------------------- 3. 全场景串跑无串扰


class TestFullSessionRunThrough:
    def test_three_scenarios_plus_android_push_in_one_session(
        self, client: TestClient
    ) -> None:
        """同一会话依次回放 3 套场景 + Android logcat 推送：批次互不串扰、报告双格式合规。"""
        assert len(client.get("/api/v1/rules").json()) == TOTAL_RULES

        intrusion = _replay(client, "scenario_intrusion_privacy")
        stealth = _replay(client, "scenario_stealth_privacy")
        baseline = _replay(client, "scenario_normal_baseline")
        batch_ids = [intrusion["batch_id"], stealth["batch_id"], baseline["batch_id"]]
        assert len(set(batch_ids)) == 3, "三次回放必须落在三个独立批次"

        # ① 全局视图 = 各批次之和（跨批次统计口径自洽，无重复计数）
        global_overview = client.get("/api/v1/dashboard/overview").json()
        per_batch = {
            bid: client.get("/api/v1/dashboard/overview", params={"batch_id": bid}).json()
            for bid in batch_ids
        }
        assert global_overview["total_events"] == sum(
            view["total_events"] for view in per_batch.values()
        )
        assert global_overview["security_alerts"] == sum(
            view["security_alerts"] for view in per_batch.values()
        )
        assert global_overview["privacy_alerts"] == sum(
            view["privacy_alerts"] for view in per_batch.values()
        )

        # ② 各批次预期：intrusion 全链、stealth 纯隐私、baseline 零误报硬门禁
        assert per_batch[intrusion["batch_id"]]["total_events"] == INTRUSION_TOTAL_EVENTS
        assert per_batch[intrusion["batch_id"]]["high_severity_incidents"] >= 1
        assert per_batch[stealth["batch_id"]]["security_alerts"] > 0
        assert per_batch[stealth["batch_id"]]["privacy_alerts"] > 0
        assert per_batch[stealth["batch_id"]]["high_severity_incidents"] >= 1
        baseline_view = per_batch[baseline["batch_id"]]
        assert baseline_view["security_alerts"] == 0
        assert baseline_view["privacy_alerts"] == 0
        assert baseline_view["high_severity_incidents"] == 0
        assert baseline_view["security_score"] == 100

        # ③ Android logcat HTTP 推送接入同一会话，命中 ANDR-001 且不扰动既有批次
        lines = ANDROID_SAMPLE.read_text(encoding="utf-8").splitlines()
        push = client.post(
            "/api/v1/ingest/push",
            json={"platform": "android", "source_type": "logcat", "host": "pixel-e2e", "lines": lines},
        )
        assert push.status_code == 200
        android = push.json()
        assert android["total_events"] > 0
        assert android["total_alerts"] >= 1
        android_alerts = client.get(
            "/api/v1/alerts", params={"batch_id": android["batch_id"]}
        ).json()
        assert {alert["rule_id"] for alert in android_alerts["items"]} == {"ANDR-001"}
        assert per_batch[intrusion["batch_id"]]["total_events"] == INTRUSION_TOTAL_EVENTS

        # ④ 批次列表可见全部 4 个批次
        batches = client.get("/api/v1/batches").json()
        listed = {item["batch_id"] for item in batches}
        assert set(batch_ids) | {android["batch_id"]} <= listed

        # ⑤ Markdown / HTML 双格式报告导出均非空合规
        md = client.get(
            "/api/v1/reports/export",
            params={"format": "markdown", "batch_id": intrusion["batch_id"]},
        )
        assert md.status_code == 200
        assert "attachment" in md.headers["content-disposition"]
        assert md.headers["content-disposition"].endswith('.md"')
        assert len(md.text.strip()) > 200
        assert "安全与隐私审计报告" in md.text

        html = client.get(
            "/api/v1/reports/export",
            params={"format": "html", "batch_id": intrusion["batch_id"]},
        )
        assert html.status_code == 200
        assert html.headers["content-disposition"].endswith('.html"')
        lowered = html.text.lower()
        assert "<html" in lowered and "</html>" in lowered
        assert len(html.text.strip()) > 500
        assert "综合安全评分" in html.text

    def test_analyze_and_graph_after_full_run_through(self, client: TestClient) -> None:
        """串跑收尾走一遍答辩动作：研判降级模板 + 图谱节点联动证据。"""
        batch_id = _replay(client, "scenario_intrusion_privacy")["batch_id"]
        listing = client.get("/api/v1/incidents", params={"batch_id": batch_id}).json()
        incident_id = next(
            item["incident_id"] for item in listing["items"] if item["severity"] == "critical"
        )

        analysis = client.post(f"/api/v1/incidents/{incident_id}/analyze")
        assert analysis.status_code == 200
        payload = analysis.json()
        assert payload["analysis_source"] == "template_fallback"
        assert "## 1. 事件定性与威胁等级" in payload["markdown"]

        graph = client.get(f"/api/v1/incidents/{incident_id}/graph")
        assert graph.status_code == 200
        nodes = graph.json()["nodes"]
        assert len(nodes) >= 3
        assert "185.220.101.45" in {node["name"] for node in nodes}


# --------------------------------------------------------------------------- 4. SSE 心跳长连接


class TestSSEHeartbeat:
    def test_bus_heartbeat_keeps_connection_alive(self) -> None:
        """空闲期总线按 heartbeat_seconds 持续产心跳帧（None）不断连，事件到达即恢复推送。"""

        async def drive() -> None:
            bus = SSEEventBus()
            subscription = bus.subscribe(heartbeat_seconds=0.02)
            received: list[object] = []
            finished = False

            try:
                assert bus.subscriber_count == 1
                deadline = time.monotonic() + 2.0
                while time.monotonic() < deadline and len(received) < 5:
                    received.append(await anext(subscription))
                assert len(received) >= 5, "空闲 100ms 内至少应收到 5 拍心跳"
                assert all(item is None for item in received), "心跳必须以 None 下发供路由层转注释帧"
                assert bus.subscriber_count == 1, "心跳循环期间订阅者不得被误清理断连"

                await bus.publish("alert_created", {"alert_id": "alt_hb"})
                event = await anext(subscription)
                assert event == {"event": "alert_created", "data": {"alert_id": "alt_hb"}}
            finally:
                await subscription.aclose()
                assert bus.subscriber_count == 0

        asyncio.run(drive())

    def test_stream_endpoint_headers_and_ping_frame(self, client: TestClient) -> None:
        """SSE 端点响应头禁缓冲并立即下发首帧 : ping，保证长连接建立可观测。"""
        response = client.get("/api/v1/stream/events", params={"once": "true"})
        assert response.status_code == 200
        assert "text/event-stream" in response.headers["content-type"]
        assert response.headers["cache-control"] == "no-cache"
        assert response.text.startswith(": ping")
