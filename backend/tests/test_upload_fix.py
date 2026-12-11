"""离线日志上传修复回归测试：GitHub HTML 包装解包、PAM 爆破解析、Android 管道日志与平台推断。"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import app.services.replay_service as replay_service_module
from app.core.database import create_db_engine, reset_engine, set_engine
from app.main import create_app


@pytest.fixture(autouse=True)
def isolated_db(tmp_path: Path):
    engine = create_db_engine(f"sqlite:///{tmp_path / 'upload_fix.db'}")
    set_engine(engine)
    yield engine
    reset_engine()
    engine.dispose()


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("LOGSENTINEL_LLM_API_KEY", "")
    replay_service_module._replay_service = None
    try:
        with TestClient(create_app()) as instance:
            yield instance
    finally:
        replay_service_module._replay_service = None


def test_upload_unwraps_github_blob_html_raw_lines_and_detects_pam_bruteforce(
    client: TestClient,
) -> None:
    pam_lines = [
        f"Jun 14 15:16:0{i} combo sshd(pam_unix)[1993{i}]: authentication failure; "
        "logname= uid=0 euid=0 tty=NODEVssh ruser= rhost=218.188.2.4  user=root\r"
        for i in range(1, 8)
    ]
    github_html = (
        '<!DOCTYPE html><html lang="en"><body>'
        f'<script type="application/json">{{"payload":{{"blob":{{"rawLines":{json.dumps(pam_lines)}}}}}}}</script>'
        "</body></html>"
    ).encode("utf-8")

    resp = client.post(
        "/api/v1/ingest/upload",
        files=[("files", ("Linux_2k.log", github_html, "text/plain"))],
        data={"source_type": "auto", "platform": "linux"},
    )
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["files"][0]["source_type"] == "auth"
    assert data["files"][0]["lines"] == 7
    assert data["files"][0]["parsed"] == 7
    assert data["total_events"] == 7
    assert data["total_alerts"] >= 1


def test_upload_rejects_plain_html_without_raw_lines(client: TestClient) -> None:
    html = b"<!DOCTYPE html><html><head><title>404</title></head><body>Not Found</body></html>"
    resp = client.post(
        "/api/v1/ingest/upload",
        files=[("files", ("not_a_log.log", html, "text/html"))],
        data={"source_type": "auto"},
    )
    assert resp.status_code == 400
    assert "HTML 网页" in resp.json()["detail"]


def test_upload_supports_android_pipe_app_logs_and_infers_android_platform(
    client: TestClient,
) -> None:
    health_lines = (
        "20171223-22:15:29:606|Step_LSC|30002312|onStandStepChanged 3579\n"
        "20171223-22:15:35:11|Step_SPUtils|30002312|getTodayTotalDetailSteps = 7015\n"
        "20171223-22:15:35:96|Step_StandReportReceiver|30002312|onReceive action: SCREEN_ON\n"
    ).encode("utf-8")

    resp = client.post(
        "/api/v1/ingest/upload",
        files=[("files", ("HealthApp_2k.log", health_lines, "text/plain"))],
        data={"source_type": "auto", "platform": "linux"},
    )
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["files"][0]["source_type"] == "logcat"
    assert data["files"][0]["parsed"] == 3
    assert data["total_events"] == 3

    batches = client.get("/api/v1/batches").json()
    assert batches[0]["batch_id"] == data["batch_id"]
    assert batches[0]["platform"] == "android"
