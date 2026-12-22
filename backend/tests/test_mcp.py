"""MCP 服务、双传输（Streamable HTTP / Stdio）、鉴权与修复建议持久化测试。"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.core.database import create_db_engine, init_db, set_engine
from app.main import create_app, sync_rules_to_db
from app.services.replay_service import resolve_backend_path

SCENARIO_DIR = resolve_backend_path("../datasets/scenarios/scenario_intrusion_privacy")


@pytest.fixture()
def mcp_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_path = tmp_path / "mcp_test.db"
    db_url = f"sqlite:///{db_path}"
    monkeypatch.setenv("LOGSENTINEL_DATABASE_URL", db_url)
    monkeypatch.setenv("LOGSENTINEL_LLM_API_KEY", "")
    monkeypatch.setenv("LOGSENTINEL_MCP_ENABLED", "true")
    monkeypatch.setenv("LOGSENTINEL_MCP_AUTH_TOKEN", "")

    engine = create_db_engine(db_url)
    set_engine(engine)
    init_db(engine)
    sync_rules_to_db()

    app = create_app()
    with TestClient(app) as client:
        yield client, db_url

    engine.dispose()
    set_engine(None)


def _upload_scenario(client: TestClient) -> dict:
    files = []
    for name in ("auth.log", "syslog", "audit.log"):
        path = SCENARIO_DIR / name
        files.append(("files", (name, path.read_bytes(), "text/plain")))
    resp = client.post("/api/v1/ingest/upload", files=files)
    assert resp.status_code == 200, resp.text
    return resp.json()


def _rpc(client: TestClient, method: str, params: dict | None = None, *, req_id: int | None = 1, headers: dict | None = None):
    body: dict = {"jsonrpc": "2.0", "method": method}
    if req_id is not None:
        body["id"] = req_id
    if params is not None:
        body["params"] = params
    return client.post("/mcp", json=body, headers=headers or {})


def test_mcp_handshake_and_http_semantics(mcp_client):
    client, _ = mcp_client

    init_resp = _rpc(
        client,
        "initialize",
        {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "pytest-agent", "version": "0.1.0"},
        },
    )
    assert init_resp.status_code == 200
    session_id = init_resp.headers.get("Mcp-Session-Id")
    assert session_id and session_id.startswith("mcp_")
    result = init_resp.json()["result"]
    assert result["protocolVersion"] == "2025-03-26"
    assert result["serverInfo"]["name"] == "logsentinel-mcp"
    assert "tools" in result["capabilities"]

    # Notification returns 202 with empty body
    notif = _rpc(
        client,
        "notifications/initialized",
        req_id=None,
        headers={"Mcp-Session-Id": session_id},
    )
    assert notif.status_code == 202

    # Unsupported GET returns 405 per Streamable HTTP spec
    get_resp = client.get("/mcp")
    assert get_resp.status_code == 405
    assert "POST" in get_resp.headers.get("Allow", "")

    # DELETE closes session cleanly
    del_resp = client.delete("/mcp", headers={"Mcp-Session-Id": session_id})
    assert del_resp.status_code == 204

    # capabilities endpoint advertises mcp summary
    caps = client.get("/api/v1/system/capabilities")
    assert caps.status_code == 200
    mcp_cap = caps.json()["mcp"]
    assert mcp_cap["enabled"] is True
    assert mcp_cap["endpoint_path"] == "/mcp"
    assert mcp_cap["auth_required"] is False
    assert mcp_cap["tool_count"] == 9


def test_mcp_tools_read_audit_and_submit_remediation_end_to_end(mcp_client):
    client, _ = mcp_client
    uploaded = _upload_scenario(client)
    batch_id = uploaded["batch_id"]

    # tools/list
    tools_resp = _rpc(client, "tools/list")
    assert tools_resp.status_code == 200
    tool_names = [t["name"] for t in tools_resp.json()["result"]["tools"]]
    for expected in (
        "get_audit_overview",
        "list_batches",
        "list_incidents",
        "get_incident_audit",
        "get_audit_report",
        "search_logs",
        "trigger_incident_analysis",
        "submit_remediation_plan",
        "update_incident_status",
    ):
        assert expected in tool_names

    # get_audit_overview
    ov = _rpc(client, "tools/call", {"name": "get_audit_overview", "arguments": {"batch_id": batch_id}})
    assert ov.status_code == 200
    ov_result = ov.json()["result"]
    assert ov_result["isError"] is False
    assert ov_result["structuredContent"]["total_events"] > 0

    # list_batches
    batches = _rpc(client, "tools/call", {"name": "list_batches", "arguments": {"limit": 10}})
    assert batches.json()["result"]["structuredContent"]["count"] == 1

    # list_incidents
    inc_list = _rpc(client, "tools/call", {"name": "list_incidents", "arguments": {"batch_id": batch_id}})
    inc_items = inc_list.json()["result"]["structuredContent"]["items"]
    assert len(inc_items) >= 1
    incident_id = inc_items[0]["incident_id"]

    # get_incident_audit with generate_analysis_if_missing
    audit = _rpc(
        client,
        "tools/call",
        {
            "name": "get_incident_audit",
            "arguments": {
                "incident_id": incident_id,
                "include_evidence": True,
                "include_graph": True,
                "generate_analysis_if_missing": True,
            },
        },
    )
    audit_data = audit.json()["result"]["structuredContent"]
    assert audit_data["incident"]["incident_id"] == incident_id
    assert audit_data["analysis"]["markdown"]
    assert len(audit_data["evidence"]) >= 1
    assert len(audit_data["graph"]["nodes"]) >= 1

    # search_logs
    logs = _rpc(client, "tools/call", {"name": "search_logs", "arguments": {"q": "shadow", "page_size": 10}})
    assert logs.json()["result"]["isError"] is False
    assert logs.json()["result"]["structuredContent"]["total"] >= 1

    # trigger_incident_analysis
    trig = _rpc(client, "tools/call", {"name": "trigger_incident_analysis", "arguments": {"incident_id": incident_id}})
    assert trig.json()["result"]["isError"] is False
    assert trig.json()["result"]["structuredContent"]["analysis_source"] == "template_fallback"

    # submit_remediation_plan with next_status transition
    rem = _rpc(
        client,
        "tools/call",
        {
            "name": "submit_remediation_plan",
            "arguments": {
                "incident_id": incident_id,
                "agent_name": "external-sec-agent",
                "priority": "immediate",
                "summary": "立即封禁攻击源 IP 并轮换受影响账号凭据。",
                "steps": [
                    {
                        "title": "封禁来源 IP",
                        "detail": "在防火墙上阻断爆破来源地址",
                        "command": "sudo iptables -A INPUT -s 185.220.101.45 -j DROP",
                        "risk_note": "确认非运维跳板机 IP",
                    },
                    {
                        "title": "撤销 SSH 会话与密钥",
                        "detail": "重置 alice 口令并检查 authorized_keys",
                    },
                ],
                "verification_steps": [
                    "确认 iptables 规则已生效",
                    "复核 auth.log 无新增来自该 IP 的登录成功记录",
                ],
                "next_status": "investigating",
            },
        },
    )
    assert rem.status_code == 200
    rem_result = rem.json()["result"]
    assert rem_result["isError"] is False
    assert rem_result["structuredContent"]["incident_status"] == "investigating"
    assert rem_result["structuredContent"]["remediation"]["agent_name"] == "external-sec-agent"

    # Verify REST incident detail returns persisted remediation
    detail = client.get(f"/api/v1/incidents/{incident_id}")
    assert detail.status_code == 200
    detail_json = detail.json()
    assert detail_json["status"] == "investigating"
    assert detail_json["remediation_count"] == 1
    assert len(detail_json["remediations"]) == 1
    assert detail_json["remediations"][0]["steps"][0]["command"].startswith("sudo iptables")

    # update_incident_status via MCP
    upd = _rpc(
        client,
        "tools/call",
        {
            "name": "update_incident_status",
            "arguments": {"incident_id": incident_id, "status": "confirmed"},
        },
    )
    assert upd.json()["result"]["structuredContent"]["status"] == "confirmed"

    # Reports include external agent remediation cleanly without forbidden purple/emojis
    md_report = client.get(f"/api/v1/reports/export?format=markdown&incident_id={incident_id}")
    assert md_report.status_code == 200
    assert "外部 Agent 修复方案" in md_report.text
    assert "external-sec-agent" in md_report.text
    assert "sudo iptables -A INPUT -s 185.220.101.45 -j DROP" in md_report.text

    html_report = client.get(f"/api/v1/reports/export?format=html&incident_id={incident_id}")
    assert html_report.status_code == 200
    assert "外部 Agent 修复方案" in html_report.text
    assert "external-sec-agent" in html_report.text
    assert "#A855F7" not in html_report.text.upper()
    assert "#FAF5FF" not in html_report.text.upper()

    # Resources & Prompts
    res_list = _rpc(client, "resources/list")
    assert len(res_list.json()["result"]["resources"]) >= 4
    res_read = _rpc(client, "resources/read", {"uri": f"logsentinel://incidents/{incident_id}"})
    assert res_read.status_code == 200
    assert incident_id in res_read.json()["result"]["contents"][0]["text"]

    rep_read = _rpc(client, "resources/read", {"uri": f"logsentinel://reports/incidents/{incident_id}.md"})
    assert rep_read.status_code == 200
    assert "外部 Agent 修复方案" in rep_read.json()["result"]["contents"][0]["text"]

    prompts = _rpc(client, "prompts/list")
    assert len(prompts.json()["result"]["prompts"]) == 2
    prompt_get = _rpc(
        client,
        "prompts/get",
        {"name": "audit_incident_and_remediate", "arguments": {"incident_id": incident_id}},
    )
    assert incident_id in prompt_get.json()["result"]["messages"][0]["content"]["text"]

    # Clear all batches cascades cleanly removing remediations
    cleared = client.delete("/api/v1/batches")
    assert cleared.status_code == 200
    assert cleared.json()["cleared"] is True


def test_mcp_auth_token_and_disable_toggle(mcp_client):
    client, _ = mcp_client

    # Rotate token
    rot = client.post("/api/v1/system/mcp-config/rotate-token")
    assert rot.status_code == 200
    plain_token = rot.json()["auth_token"]
    assert plain_token.startswith("ls_mcp_")

    # GET config must never leak plaintext token
    cfg = client.get("/api/v1/system/mcp-config")
    assert cfg.status_code == 200
    assert cfg.json()["has_auth_token"] is True
    assert plain_token not in cfg.text

    # Unauthenticated call fails 401
    unauth = _rpc(client, "ping")
    assert unauth.status_code == 401
    assert unauth.headers.get("WWW-Authenticate") == "Bearer"

    # Valid Bearer token succeeds 200
    authed = _rpc(client, "ping", headers={"Authorization": f"Bearer {plain_token}"})
    assert authed.status_code == 200

    # Disable MCP -> 503
    dis = client.put("/api/v1/system/mcp-config", json={"enabled": False})
    assert dis.status_code == 200
    assert dis.json()["enabled"] is False
    disabled_call = _rpc(client, "ping", headers={"Authorization": f"Bearer {plain_token}"})
    assert disabled_call.status_code == 503

    # Self-test reports ok=False when disabled
    probe = client.post("/api/v1/system/mcp-config/test")
    assert probe.status_code == 200
    assert probe.json()["ok"] is False

    # Re-enable and clear token
    en = client.put("/api/v1/system/mcp-config", json={"enabled": True, "clear_auth_token": True})
    assert en.status_code == 200
    assert en.json()["enabled"] is True
    assert en.json()["has_auth_token"] is False

    probe_ok = client.post("/api/v1/system/mcp-config/test")
    assert probe_ok.status_code == 200
    assert probe_ok.json()["ok"] is True
    assert probe_ok.json()["tool_count"] == 9


def test_mcp_stdio_transport_subprocess(mcp_client):
    _, db_url = mcp_client
    env = dict(os.environ)
    env["LOGSENTINEL_DATABASE_URL"] = db_url
    env["LOGSENTINEL_LLM_API_KEY"] = ""
    backend_dir = Path(__file__).resolve().parents[1]

    requests = "\n".join(
        [
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-03-26",
                        "capabilities": {},
                        "clientInfo": {"name": "stdio-test", "version": "1.0"},
                    },
                }
            ),
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "get_audit_overview", "arguments": {}},
                }
            ),
        ]
    ) + "\n"

    proc = subprocess.run(
        [sys.executable, "-m", "app.mcp.stdio"],
        input=requests,
        text=True,
        capture_output=True,
        cwd=str(backend_dir),
        env=env,
        timeout=20,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    lines = [line for line in proc.stdout.splitlines() if line.strip()]
    assert len(lines) == 3  # notification produces no response line
    r1, r2, r3 = (json.loads(line) for line in lines)
    assert r1["result"]["serverInfo"]["name"] == "logsentinel-mcp"
    assert len(r2["result"]["tools"]) == 9
    assert r3["result"]["isError"] is False
