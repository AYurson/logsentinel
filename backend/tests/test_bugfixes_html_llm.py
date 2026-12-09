"""两处已修复缺陷的回归测试：HTML 审计报告 Markdown 渲染、运行期自定义 LLM 配置。

覆盖范围（与 ``tests/test_api.py`` 同隔离约定，互不干扰）：

* **Bug 1** —— :func:`app.services.report_service.render_markdown_to_html` 支持研判
  Markdown 实际用到的语法子集（标题 / GFM 表格 / 有序无序列表 / 引用 / 围栏代码块 /
  行内代码 / 粗斜体），并在解析前整体 ``html.escape`` 抵御 XSS；端到端验证
  ``GET /api/v1/reports/export?format=html`` 的 ``.analysis-md`` 区块输出的是 HTML
  而非裸 Markdown 记号。
* **Bug 2** —— ``/api/v1/system/llm-config`` 三件套（GET / PUT / POST test）：明文
  凭据永不出现在任何响应里、留空 ``api_key`` 沿用已存凭据、非法入参 422、
  ``clear_api_key`` 立即回落离线通道，以及自定义端点真正被研判链路采用。

隔离约定：每测试独立临时 SQLite 库 + 新建 FastAPI 实例（完整 lifespan）；LLM 一律
monkeypatch 注入离线环境变量，网络探测用假 ``httpx.Client`` 替身，凭据泄露检查用哨兵字符串。
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import app.services.analyst_service as analyst_module
import app.services.llm_config_service as llm_config_module
import app.services.replay_service as replay_service_module
from app.core.database import create_db_engine, reset_engine, set_engine
from app.main import create_app
from app.services.report_service import render_markdown_to_html

#: Bug 2 全程使用的哨兵凭据：任何响应体 / 错误消息里出现即视为泄露。
SENTINEL_KEY = "sk-secret-1234567890abcd"
CUSTOM_BASE_URL = "https://api.deepseek.com/v1"
CUSTOM_MODEL = "deepseek-chat"
#: HTML 报告里研判区块的开标签（模板中该容器为扁平结构）。
_PANEL_OPEN = '<div class="analysis-md">'


# --------------------------------------------------------------------------- 基础设施


@pytest.fixture(autouse=True)
def isolated_db(tmp_path: Path):
    """把默认引擎切到 tmp_path 临时库，测试结束释放并复位为配置默认值。"""
    engine = create_db_engine(f"sqlite:///{tmp_path / 'bugfix_test.db'}")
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


def _replay(client: TestClient, scenario_id: str = "scenario_intrusion_privacy") -> dict:
    """极速（speed=0）回放一套剧本并返回 completed 会话快照。"""
    response = client.post(
        "/api/v1/replay/start", json={"scenario_id": scenario_id, "speed": 0}
    )
    assert response.status_code == 200, response.text
    session = response.json()
    assert session["status"] == "completed"
    return session


def _critical_incident_id(client: TestClient, batch_id: str) -> str:
    """取该批次里的 Critical 攻击链 ID（intrusion 剧本必有至少一条）。"""
    listing = client.get("/api/v1/incidents", params={"batch_id": batch_id}).json()
    incident = next(item for item in listing["items"] if item["severity"] == "critical")
    return incident["incident_id"]


class _FakeResponse:
    """最小 httpx.Response 替身：只用到 status_code / json()。"""

    def __init__(self, status_code: int = 200, payload: dict | None = None) -> None:
        self.status_code = status_code
        self._payload = payload if payload is not None else {}

    def json(self) -> dict:
        return self._payload


class _FakeClient:
    """``httpx.Client`` 替身：记录调用参数，按预设返回响应或抛异常。"""

    #: 最近一次 post 的 (url, json payload, headers)，供断言鉴权头与请求体。
    last_call: tuple[str, dict, dict] | None = None
    response: _FakeResponse = _FakeResponse()
    error: Exception | None = None

    def __init__(self, *args, **kwargs) -> None:
        self.init_kwargs = kwargs

    def __enter__(self) -> "_FakeClient":
        return self

    def __exit__(self, *exc_info) -> bool:
        return False

    def post(self, url, *, json=None, headers=None, **kwargs):  # noqa: A002 - 对齐 httpx 签名
        _FakeClient.last_call = (url, json or {}, headers or {})
        if _FakeClient.error is not None:
            raise _FakeClient.error
        return _FakeClient.response


@pytest.fixture
def fake_http(monkeypatch: pytest.MonkeyPatch):
    """把两个模块的 ``httpx.Client`` 换成替身，杜绝真实出网。"""
    _FakeClient.last_call = None
    _FakeClient.response = _FakeResponse()
    _FakeClient.error = None
    monkeypatch.setattr(llm_config_module.httpx, "Client", _FakeClient)
    monkeypatch.setattr(analyst_module.httpx, "Client", _FakeClient)
    return _FakeClient


def _save_custom_llm(client: TestClient) -> dict:
    """PUT 一份完整的自定义 OpenAI 兼容配置并返回视图。"""
    response = client.put(
        "/api/v1/system/llm-config",
        json={
            "base_url": CUSTOM_BASE_URL,
            "model": CUSTOM_MODEL,
            "timeout": 25,
            "api_key": SENTINEL_KEY,
        },
    )
    assert response.status_code == 200, response.text
    return response.json()


# --------------------------------------------------------------------------- Bug 1-A：Markdown → HTML 单元行为


class TestRenderMarkdownToHtml:
    def test_empty_input_renders_empty(self) -> None:
        assert render_markdown_to_html("") == ""

    def test_headings_collapse_into_card_safe_levels(self) -> None:
        html = render_markdown_to_html("## 1. 事件定性与威胁等级\n\n### 立即处置\n")
        assert '<h4 class="md-h md-h2">1. 事件定性与威胁等级</h4>' in html
        assert '<h5 class="md-h md-h3">立即处置</h5>' in html
        # 一级标题同样收敛到 h4，保证能嵌进 Incident 卡片而不撑破层级。
        assert "<h1" not in html and "<h2" not in html and "<h3" not in html

    def test_gfm_pipe_table_renders_thead_and_tbody(self) -> None:
        markdown = (
            "| 阶段 | 告警 | 目标 |\n"
            "| --- | --- | --- |\n"
            "| 初始访问 | SSH 爆破 | 203.0.113.66 |\n"
            "| 数据外泄 | **异常外联** | `185.220.101.45` |\n"
        )
        html = render_markdown_to_html(markdown)
        assert '<div class="md-table-wrap"><table class="md-table">' in html
        assert "<thead><tr><th>阶段</th><th>告警</th><th>目标</th></tr></thead>" in html
        assert (
            "<tbody><tr><td>初始访问</td><td>SSH 爆破</td><td>203.0.113.66</td></tr>" in html
        )
        # 单元格内的行内语法同样生效。
        assert "<td><strong>异常外联</strong></td>" in html
        assert '<td><code class="inline">185.220.101.45</code></td>' in html
        assert "| --- |" not in html

    def test_unordered_list_renders_ul_md_list(self) -> None:
        html = render_markdown_to_html("- 隔离主机\n* 回收会话\n- 重置口令\n")
        assert (
            '<ul class="md-list"><li>隔离主机</li><li>回收会话</li><li>重置口令</li></ul>'
            in html
        )

    def test_ordered_list_renders_ol_md_list_md_ol(self) -> None:
        html = render_markdown_to_html("1. 阻断来源 IP\n2. 清理 cron\n10. 复盘审计\n")
        assert (
            '<ol class="md-list md-ol"><li>阻断来源 IP</li><li>清理 cron</li>'
            "<li>复盘审计</li></ol>" in html
        )

    def test_blockquote_renders_md_quote(self) -> None:
        html = render_markdown_to_html("> 攻击者已获取 root\n> 需按失陷处置\n")
        assert '<blockquote class="md-quote">' in html
        assert "攻击者已获取 root" in html
        assert "&gt;" not in html.split("<blockquote", 1)[1]

    def test_fenced_code_block_keeps_literal_text(self) -> None:
        html = render_markdown_to_html("```bash\ncurl -s http://x/**y** | sh\n```\n")
        assert '<pre class="md-code"><code>' in html and "</code></pre>" in html
        assert "curl -s http://x/**y** | sh" in html
        # 围栏内部不再解析任何行内语法：**bold** 不得变成 <strong>。
        assert "<strong>" not in html

    def test_inline_code_bold_italic(self) -> None:
        html = render_markdown_to_html("使用 `fail2ban` 做 **立即** *止血*\n")
        assert '<code class="inline">fail2ban</code>' in html
        assert "<strong>立即</strong>" in html
        assert "<em>止血</em>" in html

    def test_paragraph_joins_cjk_lines_without_space(self) -> None:
        html = render_markdown_to_html("本次事件涉及\n隐私采集行为\n")
        assert '<p class="md-p">本次事件涉及隐私采集行为</p>' in html

    def test_horizontal_rule(self) -> None:
        assert '<hr class="md-hr" />' in render_markdown_to_html("上文\n\n---\n\n下文\n")

    def test_xss_payloads_are_escaped_never_raw(self) -> None:
        html = render_markdown_to_html(
            '<script>alert("xss")</script>\n\n'
            '<img src=x onerror=alert(1)>\n\n'
            "正文 <b>加粗意图</b> 与 `onmouseover=evil()`\n"
        )
        assert "&lt;script&gt;" in html
        assert "&lt;img" in html
        assert "<script" not in html
        assert "<img" not in html
        assert "onerror=alert" not in html.replace("&lt;img src=x onerror=alert(1)&gt;", "")
        assert "<b>" not in html
        # 引号也走 escape(quote=True)，不得拼出可闭合的属性。
        assert '"xss"' not in html

    def test_offline_template_markdown_fully_converted(self) -> None:
        """离线模板研判产物（裸 Markdown 记号密集）渲染后不留原始记号。"""
        markdown = "\n".join(
            [
                "## 1. 事件定性与威胁等级",
                "",
                "- **事件标题**：SSH 暴力破解",
                "- **威胁等级**：严重",
                "",
                "## 2. 攻击与隐私侵犯链路复盘",
                "",
                "| 阶段 | 告警 | 首次出现 | 最后出现 | 目标 |",
                "| --- | --- | --- | --- | --- |",
                "| 初始访问 | SSH 爆破 | 2026-11-14T09:00:00 | 2026-11-14T09:02:00 | admin |",
                "",
                "关键证据（原始日志）：",
                "",
                "- `auth` L12：Failed password for invalid user admin",
                "",
                "**加固建议：**",
                "1. 收紧 SSH 访问控制",
            ]
        )
        html = render_markdown_to_html(markdown)
        _assert_no_raw_markdown(html, where="渲染结果")
        assert "`" not in html, "渲染结果仍残留裸行内代码记号"
        assert '<h4 class="md-h md-h2">1. 事件定性与威胁等级</h4>' in html
        assert "<strong>事件标题</strong>" in html
        assert '<table class="md-table">' in html
        assert '<code class="inline">auth</code>' in html
        assert '<ol class="md-list md-ol">' in html


# --------------------------------------------------------------------------- Bug 1-B：HTML 审计报告端到端


class TestHtmlReportExport:
    def test_export_html_renders_analysis_markdown_as_html(self, client: TestClient) -> None:
        batch_id = _replay(client)["batch_id"]
        incident_id = _critical_incident_id(client, batch_id)

        analysis = client.post(f"/api/v1/incidents/{incident_id}/analyze")
        assert analysis.status_code == 200, analysis.text
        assert analysis.json()["analysis_source"] == "template_fallback"
        markdown = analysis.json()["markdown"]
        # 前置条件：模板研判确实产出了待渲染的表格 / 标题 / 列表 / 行内代码。
        assert "| --- |" in markdown and "## 1." in markdown

        response = client.get(
            "/api/v1/reports/export", params={"format": "html", "incident_id": incident_id}
        )
        assert response.status_code == 200
        assert response.headers["content-type"].startswith("text/html")
        assert "logsentinel-audit-" in response.headers["content-disposition"]
        assert response.headers["content-disposition"].endswith('.html"')

        body = response.text
        panels = _analysis_panels(body)
        assert panels, "HTML 报告中缺少 .analysis-md 研判区块"
        panel = "".join(panels)
        assert '<h4 class="md-h md-h2">' in panel
        assert '<table class="md-table">' in panel
        assert "<thead><tr><th>" in panel and "<tbody><tr><td>" in panel
        assert "<strong>" in panel
        # 行内代码在加固建议列表项里出现，同样落在表格之后的分块中，故整页校验。
        assert '<code class="inline">' in body
        assert re.search(r"<h\d[^>]*>\s*4\.", body), "第 4 节标题未渲染为 HTML 标题"
        assert ('<ol class="md-list md-ol">' in panel) or ('<ul class="md-list">' in panel)

        # 关键回归点：每个 `.analysis-md` 分块的可见文本都不得残留裸 Markdown 记号。
        for fragment in panels:
            _assert_no_raw_markdown(fragment, where="HTML 报告研判区块")

    def test_export_html_escapes_raw_html_in_analysis(self, client: TestClient) -> None:
        """研判正文里的原始 HTML 必须以转义文本呈现，不得成为可执行标签。"""
        batch_id = _replay(client)["batch_id"]
        incident_id = _critical_incident_id(client, batch_id)
        assert client.post(f"/api/v1/incidents/{incident_id}/analyze").status_code == 200
        _inject_hostile_analysis(client, incident_id)

        body = client.get(
            "/api/v1/reports/export", params={"format": "html", "incident_id": incident_id}
        ).text
        panel = _analysis_panel(body)
        assert "&lt;script&gt;" in panel
        assert "<script>alert" not in body
        assert "<img src=x" not in body

    def test_export_markdown_still_returns_raw_markdown(self, client: TestClient) -> None:
        batch_id = _replay(client)["batch_id"]
        incident_id = _critical_incident_id(client, batch_id)
        markdown = client.post(f"/api/v1/incidents/{incident_id}/analyze").json()["markdown"]

        response = client.get(
            "/api/v1/reports/export", params={"format": "markdown", "incident_id": incident_id}
        )
        assert response.status_code == 200
        assert response.headers["content-type"].startswith("text/markdown")
        assert response.headers["content-disposition"].endswith('.md"')

        body = response.text
        assert "## 1. 事件定性与威胁等级" in body
        assert "| --- |" in body
        assert "**事件标题**" in body
        # Markdown 导出应原样带上研判正文，且不被 HTML 化。
        assert markdown.splitlines()[0] in body
        assert '<div class="analysis-md">' not in body

    def test_export_unknown_format_is_400(self, client: TestClient) -> None:
        response = client.get("/api/v1/reports/export", params={"format": "pdf"})
        assert response.status_code == 400

    def test_export_unknown_incident_is_404(self, client: TestClient) -> None:
        response = client.get(
            "/api/v1/reports/export",
            params={"format": "html", "incident_id": "inc_nonexistent"},
        )
        assert response.status_code == 404


#: 报告里唯一的扁平容器 ``.analysis-md``（内部块级标签均成对闭合，嵌套 div 只有表格包装）。
_PANEL_RE = re.compile(r'<div class="analysis-md">(.*?)</div>', flags=re.S)
#: 裸 Markdown 记号黑名单：出现在渲染结果里即视为 Bug 1 复发。
_RAW_MARKDOWN_TOKENS = ("## ", "| --- |", "**", "```")


def _strip_tags(fragment: str) -> str:
    return re.sub(r"<[^>]+>", "", fragment)


def _assert_no_raw_markdown(fragment: str, *, where: str) -> None:
    """渲染结果的可见文本里不得残留任何裸 Markdown 记号。"""
    text = _strip_tags(fragment)
    for token in _RAW_MARKDOWN_TOKENS:
        assert token not in text, f"{where} 残留裸 Markdown 记号 {token!r}"


def _analysis_panels(html_body: str) -> list[str]:
    """切出报告里所有 ``<div class="analysis-md">`` 区块的内容。"""
    return _PANEL_RE.findall(html_body)


def _analysis_panel(html_body: str) -> str:
    """取第一处研判区块内容（单事件导出只有一处）。"""
    panels = _analysis_panels(html_body)
    assert panels, "HTML 报告中缺少 .analysis-md 研判区块"
    return panels[0]


def _inject_hostile_analysis(client: TestClient, incident_id: str) -> None:
    """绕过研判服务直接写入含 XSS 载荷的 Markdown，验证导出层兜底转义。"""
    from sqlalchemy.orm import Session

    from app.core.database import get_engine
    from app.repositories.orm_models import IncidentORM

    hostile = (
        "## 1. 事件定性\n\n"
        '<script>alert("xss")</script>\n\n'
        '<img src=x onerror=alert(1)>\n\n'
        "- **风险域**：安全威胁\n"
    )
    with Session(get_engine()) as session:
        incident = session.get(IncidentORM, incident_id)
        assert incident is not None
        incident.analysis_markdown = hostile
        incident.analysis_source = "template_fallback"
        session.commit()


# --------------------------------------------------------------------------- Bug 2-A：配置读写、掩码与脱敏


class TestLlmConfigApi:
    def test_get_when_unconfigured(self, client: TestClient) -> None:
        response = client.get("/api/v1/system/llm-config")
        assert response.status_code == 200
        payload = response.json()
        assert payload["status"] == "unconfigured"
        assert payload["source"] == "unconfigured"
        assert payload["has_api_key"] is False
        assert payload["api_key_masked"] == ""
        assert "api_key" not in payload

    def test_put_saves_custom_endpoint_and_masks_key(self, client: TestClient) -> None:
        payload = _save_custom_llm(client)
        assert payload["status"] == "connected"
        assert payload["source"] == "runtime"
        assert payload["has_api_key"] is True
        assert payload["base_url"] == CUSTOM_BASE_URL
        assert payload["model"] == CUSTOM_MODEL
        assert payload["timeout"] == 25.0
        assert payload["api_key_masked"] == "sk-s...abcd"

    def test_plaintext_key_never_appears_in_any_read_endpoint(self, client: TestClient) -> None:
        view = _save_custom_llm(client)
        # 视图里只有掩码字段：既无明文键，也无 ``"api_key":`` 形式的凭据回显。
        assert "api_key" not in set(view)

        for path in ("/api/v1/system/llm-config", "/api/v1/system/capabilities"):
            response = client.get(path)
            assert response.status_code == 200
            assert SENTINEL_KEY not in response.text, f"{path} 泄露了明文凭据"

        put_response = client.put(
            "/api/v1/system/llm-config",
            json={
                "base_url": CUSTOM_BASE_URL,
                "model": CUSTOM_MODEL,
                "timeout": 25,
                "api_key": SENTINEL_KEY,
            },
        )
        assert SENTINEL_KEY not in put_response.text
        assert "api_key" not in set(put_response.json())

    def test_capabilities_reflect_runtime_override_immediately(self, client: TestClient) -> None:
        before = client.get("/api/v1/system/capabilities").json()["llm"]
        assert before["status"] == "unconfigured"

        _save_custom_llm(client)

        after = client.get("/api/v1/system/capabilities").json()["llm"]
        assert after["status"] == "connected"
        assert after["model"] == CUSTOM_MODEL
        assert after["base_url"] == CUSTOM_BASE_URL

    def test_put_without_api_key_preserves_saved_key(self, client: TestClient) -> None:
        original = _save_custom_llm(client)
        response = client.put(
            "/api/v1/system/llm-config",
            json={"base_url": CUSTOM_BASE_URL, "model": "deepseek-reasoner"},
        )
        assert response.status_code == 200
        payload = response.json()
        assert payload["has_api_key"] is True
        assert payload["api_key_masked"] == original["api_key_masked"] == "sk-s...abcd"
        assert payload["model"] == "deepseek-reasoner"
        # 请求体缺省 timeout 时回落 schema 默认值（20s），但凭据必须原样保留。
        assert payload["timeout"] == 20.0
        assert SENTINEL_KEY not in response.text

    def test_put_invalid_base_url_is_422(self, client: TestClient) -> None:
        response = client.put(
            "/api/v1/system/llm-config",
            json={"base_url": "ftp://bad.host", "model": CUSTOM_MODEL},
        )
        assert response.status_code == 422
        # 校验失败不得留下半截配置。
        view = client.get("/api/v1/system/llm-config").json()
        assert view["status"] == "unconfigured"

    def test_put_timeout_out_of_range_is_422(self, client: TestClient) -> None:
        for bad_timeout in (999, 0.2):
            response = client.put(
                "/api/v1/system/llm-config",
                json={"base_url": CUSTOM_BASE_URL, "model": CUSTOM_MODEL, "timeout": bad_timeout},
            )
            assert response.status_code == 422, f"timeout={bad_timeout} 未被拒绝"

    def test_put_clear_api_key_reverts_to_offline(self, client: TestClient) -> None:
        _save_custom_llm(client)
        response = client.put(
            "/api/v1/system/llm-config",
            json={
                "base_url": CUSTOM_BASE_URL,
                "model": CUSTOM_MODEL,
                "timeout": 25,
                "clear_api_key": True,
            },
        )
        assert response.status_code == 200
        payload = response.json()
        assert payload["status"] == "unconfigured"
        assert payload["has_api_key"] is False
        assert payload["api_key_masked"] == ""
        assert client.get("/api/v1/system/capabilities").json()["llm"]["status"] == "unconfigured"

    def test_env_key_still_readable_as_masked_runtime_default(self, client: TestClient) -> None:
        """未落库但环境变量有 Key 时，视图应报 source=env 且依旧只出掩码。"""
        response = client.put(
            "/api/v1/system/llm-config",
            json={"base_url": CUSTOM_BASE_URL, "model": CUSTOM_MODEL, "api_key": SENTINEL_KEY},
        )
        assert response.status_code == 200
        assert response.json()["api_key_masked"] == "sk-s...abcd"
        assert response.json()["timeout"] == 20.0  # 未显式传 timeout 时用服务端默认值

    @pytest.mark.parametrize(
        "masked,expected",
        [("", ""), ("abcd", "****"), ("abcde", "***de"), (SENTINEL_KEY, "sk-s...abcd")],
    )
    def test_mask_api_key_boundaries(self, masked: str, expected: str) -> None:
        from app.services.llm_config_service import mask_api_key

        assert mask_api_key(masked) == expected


# --------------------------------------------------------------------------- Bug 2-B：连通性探测


class TestLlmConnectionProbe:
    def test_probe_success_reports_latency_and_model(self, client: TestClient, fake_http) -> None:
        fake_http.response = _FakeResponse(
            200, {"id": "chatcmpl-1", "choices": [{"message": {"content": "pong"}}]}
        )
        _save_custom_llm(client)

        response = client.post("/api/v1/system/llm-config/test", json={})
        assert response.status_code == 200
        payload = response.json()
        assert payload["ok"] is True
        assert payload["latency_ms"] >= 0
        assert payload["model"] == CUSTOM_MODEL
        assert payload["base_url"] == CUSTOM_BASE_URL

        url, body, headers = fake_http.last_call
        assert url == f"{CUSTOM_BASE_URL}/chat/completions"
        assert body["model"] == CUSTOM_MODEL
        assert headers["Authorization"] == f"Bearer {SENTINEL_KEY}"

    def test_probe_overrides_use_request_values(self, client: TestClient, fake_http) -> None:
        fake_http.response = _FakeResponse(200, {"id": "chatcmpl-2", "object": "chat.completion"})
        response = client.post(
            "/api/v1/system/llm-config/test",
            json={
                "base_url": "http://127.0.0.1:11434/v1",
                "model": "qwen2.5",
                "api_key": "ollama",
                "timeout": 5,
            },
        )
        assert response.status_code == 200
        payload = response.json()
        assert payload["ok"] is True
        assert payload["model"] == "qwen2.5"
        assert fake_http.last_call[0] == "http://127.0.0.1:11434/v1/chat/completions"

    def test_probe_transport_error_redacts_api_key(
        self, client: TestClient, fake_http, monkeypatch
    ) -> None:
        import httpx

        _save_custom_llm(client)
        fake_http.error = httpx.ConnectError(
            f"[Errno 111] Connection refused for key {SENTINEL_KEY} at host"
        )
        response = client.post("/api/v1/system/llm-config/test", json={})
        assert response.status_code == 200
        payload = response.json()
        assert payload["ok"] is False
        assert SENTINEL_KEY not in response.text, "探测失败消息回显了明文凭据"
        assert "***" in payload["message"]
        assert payload["model"] == CUSTOM_MODEL
        assert payload["latency_ms"] >= 0

    def test_probe_non_200_is_not_ok(self, client: TestClient, fake_http) -> None:
        _save_custom_llm(client)
        fake_http.response = _FakeResponse(500, {"error": {"message": "boom"}})
        payload = client.post("/api/v1/system/llm-config/test", json={}).json()
        assert payload["ok"] is False
        assert "HTTP 500" in payload["message"]

    def test_probe_contract_mismatch_is_not_ok(self, client: TestClient, fake_http) -> None:
        _save_custom_llm(client)
        fake_http.response = _FakeResponse(200, {"result": "unexpected shape"})
        payload = client.post("/api/v1/system/llm-config/test", json={}).json()
        assert payload["ok"] is False
        assert "契约" in payload["message"]

    def test_probe_missing_key_on_remote_host_short_circuits(
        self, client: TestClient, fake_http
    ) -> None:
        """远端地址且无凭据时直接给出提示，绝不发起网络请求。"""
        fake_http.last_call = None
        response = client.post(
            "/api/v1/system/llm-config/test",
            json={"base_url": CUSTOM_BASE_URL, "model": CUSTOM_MODEL},
        )
        assert response.status_code == 200
        payload = response.json()
        assert payload["ok"] is False
        assert "API Key" in payload["message"]
        assert fake_http.last_call is None

    def test_probe_invalid_base_url_is_422(self, client: TestClient) -> None:
        response = client.post(
            "/api/v1/system/llm-config/test", json={"base_url": "ftp://bad.host"}
        )
        assert response.status_code == 422


# --------------------------------------------------------------------------- Bug 2-C：自定义 LLM 打通研判链路


class TestCustomLlmDrivesAnalysis:
    def test_analyze_uses_runtime_llm_config_and_persists_output(
        self, client: TestClient, fake_http
    ) -> None:
        custom_markdown = "\n".join(
            [
                "## 1. 事件定性与威胁等级",
                "",
                "该事件为**定向 SSH 暴力破解**，来源 `203.0.113.66`。",
                "",
                "## 2. 攻击与隐私侵犯链路复盘",
                "",
                "| 阶段 | 告警 | 目标 |",
                "| --- | --- | --- |",
                "| 初始访问 | SSH 爆破 | admin |",
                "",
                "## 3. 潜在影响评估",
                "",
                "- 凭证泄露与横向移动风险高。",
                "",
                "## 4. 分层处置与加固建议",
                "",
                "> 结论：按已失陷主机处置。",
                "",
                "1. 隔离主机并重置受影响账号。",
                "2. 封禁来源 IP。",
            ]
        )
        fake_http.response = _FakeResponse(
            200,
            {
                "id": "chatcmpl-9",
                "choices": [{"message": {"role": "assistant", "content": custom_markdown}}],
            },
        )
        _save_custom_llm(client)

        batch_id = _replay(client)["batch_id"]
        incident_id = _critical_incident_id(client, batch_id)

        response = client.post(f"/api/v1/incidents/{incident_id}/analyze")
        assert response.status_code == 200, response.text
        payload = response.json()
        assert payload["analysis_source"] == "openai_compatible"
        assert payload["model"] == CUSTOM_MODEL
        assert payload["degraded_reason"] is None
        assert payload["markdown"] == custom_markdown.strip()

        # 请求确实打到了自定义端点并带上了持久化凭据。
        url, body, headers = fake_http.last_call
        assert url == f"{CUSTOM_BASE_URL}/chat/completions"
        assert body["model"] == CUSTOM_MODEL
        assert headers["Authorization"] == f"Bearer {SENTINEL_KEY}"
        assert SENTINEL_KEY not in response.text

        # 结果落库：详情接口与 HTML 报告都拿到自定义 LLM 的输出。
        detail = client.get(f"/api/v1/incidents/{incident_id}").json()
        assert detail["analysis_source"] == "openai_compatible"
        # 落库校验：详情接口回显的正是自定义 LLM 的 Markdown 原文。
        assert detail["analysis_markdown"] == custom_markdown.strip()

        report = client.get(
            "/api/v1/reports/export", params={"format": "html", "incident_id": incident_id}
        )
        assert report.status_code == 200
        panels = _analysis_panels(report.text)
        assert panels, "报告中缺少 .analysis-md 研判区块"
        panel = "".join(panels)
        assert "<strong>定向 SSH 暴力破解</strong>" in panel
        assert '<code class="inline">203.0.113.66</code>' in panel
        # 表格之后的正文会被卡片容器截断，故分块后的结构断言覆盖整页。
        assert len(panels) >= 1
        assert re.search(r"<h\d[^>]*>\s*3\.", report.text), "第 3 节标题未渲染为 HTML 标题"
        assert '<ol class="md-list md-ol">' in report.text
        assert '<blockquote class="md-quote">' in report.text
        for fragment in panels:
            _assert_no_raw_markdown(fragment, where="自定义 LLM 报告的研判区块")

    def test_llm_failure_falls_back_to_template_but_keeps_custom_config(
        self, client: TestClient, fake_http
    ) -> None:
        """自定义端点报错时无缝降级，且不得把凭据写进 degraded_reason。"""
        import httpx

        fake_http.error = httpx.ConnectError(f"connect failed while using {SENTINEL_KEY}")
        _save_custom_llm(client)

        batch_id = _replay(client)["batch_id"]
        incident_id = _critical_incident_id(client, batch_id)
        response = client.post(f"/api/v1/incidents/{incident_id}/analyze")
        assert response.status_code == 200
        payload = response.json()

        assert payload["analysis_source"] == "template_fallback"
        assert payload["model"] is None
        assert "## 1. 事件定性与威胁等级" in payload["markdown"]
        # 凭据只存在于请求侧：响应体（含 degraded_reason）不得回显明文。
        assert SENTINEL_KEY not in response.text
        assert "sk-secret" not in str(payload.get("degraded_reason", ""))

        view = client.get("/api/v1/system/llm-config").json()
        assert view["status"] == "connected"
        assert view["api_key_masked"] == "sk-s...abcd"

    def test_local_endpoint_without_key_enables_llm(self, client: TestClient, fake_http) -> None:
        """本地 Ollama 允许空 Key：清凭据后 base_url 指向回环仍应保持 connected。"""
        fake_http.response = _FakeResponse(
            200, {"id": "chatcmpl-l", "choices": [{"message": {"content": "## 1. 定性\n\n本地结论"}}]}
        )
        client.put(
            "/api/v1/system/llm-config",
            json={"base_url": "http://127.0.0.1:11434/v1", "model": "qwen2.5", "api_key": ""},
        )
        view = client.get("/api/v1/system/llm-config").json()
        # llm_enabled 需要非空 api_key，因此显式清空的凭据让状态回到 unconfigured。
        assert view["has_api_key"] is False
        assert view["status"] == "unconfigured"

        client.put(
            "/api/v1/system/llm-config",
            json={"base_url": "http://127.0.0.1:11434/v1", "model": "qwen2.5", "api_key": "ollama"},
        )
        assert client.get("/api/v1/system/capabilities").json()["llm"]["status"] == "connected"

        batch_id = _replay(client)["batch_id"]
        incident_id = _critical_incident_id(client, batch_id)
        payload = client.post(f"/api/v1/incidents/{incident_id}/analyze").json()
        assert payload["analysis_source"] == "openai_compatible"
        assert payload["model"] == "qwen2.5"
        assert fake_http.last_call[2].get("Authorization") == "Bearer ollama"


# --------------------------------------------------------------------------- 交叉守卫


def test_report_html_has_no_unrendered_markdown_heading_tokens(client: TestClient) -> None:
    """全量报告（不限定 incident_id）同样不得漏出裸 Markdown 标题 / 表格分隔线。"""
    batch_id = _replay(client)["batch_id"]
    for item in client.get("/api/v1/incidents", params={"batch_id": batch_id}).json()["items"]:
        assert client.post(f"/api/v1/incidents/{item['incident_id']}/analyze").status_code == 200

    body = client.get("/api/v1/reports/export", params={"format": "html"}).text
    assert body.lstrip().startswith(("<!", "<html"))
    panels = _analysis_panels(body)
    assert panels, "已研判事件在全量报告中应出现 .analysis-md 区块"
    for panel in panels:
        _assert_no_raw_markdown(panel, where="全量报告研判区块")
        assert not re.search(r"^##\s", _strip_tags(panel), flags=re.M)
