"""运行期 MCP 服务配置（持久化到 ``system_settings``，``key="mcp_config"``）。"""

from __future__ import annotations

import hmac
import json
import secrets
import time
from dataclasses import dataclass
from typing import Any

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.domain.models import utcnow
from app.mcp.server import (
    DEFAULT_PROTOCOL_VERSION,
    MCP_PROMPTS,
    MCP_RESOURCES,
    MCP_TOOLS,
    LogSentinelMcpServer,
)
from app.repositories.orm_models import SystemSettingORM
from app.services.llm_config_service import mask_api_key

MCP_CONFIG_KEY = "mcp_config"
MCP_ENDPOINT_PATH = "/mcp"
MCP_STDIO_COMMAND = "logsentinel-mcp"


@dataclass(frozen=True)
class EffectiveMcpSettings:
    enabled: bool
    auth_token: str
    source: str  # "runtime" | "env" | "default"


def _load_runtime_row(session: Session) -> dict[str, Any] | None:
    row = session.get(SystemSettingORM, MCP_CONFIG_KEY)
    if row is None:
        return None
    try:
        parsed = json.loads(row.value_json or "{}")
    except ValueError:
        return None
    return parsed if isinstance(parsed, dict) else None


def get_effective_mcp_settings(session: Session) -> EffectiveMcpSettings:
    defaults = get_settings()
    runtime = _load_runtime_row(session)
    if runtime is not None:
        enabled = (
            bool(runtime["enabled"])
            if "enabled" in runtime and isinstance(runtime["enabled"], bool)
            else bool(defaults.mcp_enabled)
        )
        token = (
            str(runtime["auth_token"]).strip()
            if "auth_token" in runtime and runtime["auth_token"] is not None
            else (defaults.mcp_auth_token or "").strip()
        )
        return EffectiveMcpSettings(enabled=enabled, auth_token=token, source="runtime")

    env_token = (defaults.mcp_auth_token or "").strip()
    source = "env" if env_token else "default"
    return EffectiveMcpSettings(
        enabled=bool(defaults.mcp_enabled),
        auth_token=env_token,
        source=source,
    )


def get_mcp_config_view(session: Session) -> dict[str, Any]:
    effective = get_effective_mcp_settings(session)
    return {
        "enabled": effective.enabled,
        "endpoint_path": MCP_ENDPOINT_PATH,
        "protocol_version": DEFAULT_PROTOCOL_VERSION,
        "has_auth_token": bool(effective.auth_token),
        "auth_token_masked": mask_api_key(effective.auth_token),
        "source": effective.source,
        "stdio_command": MCP_STDIO_COMMAND,
        "tools": [
            {
                "name": t["name"],
                "title": t["title"],
                "description": t["description"],
                "access": t["access"],
            }
            for t in MCP_TOOLS
        ],
        "resources": [
            {
                "uri": r["uri"],
                "name": r["name"],
                "description": r["description"],
                "mime_type": r["mimeType"],
            }
            for r in MCP_RESOURCES
        ],
        "prompts": [
            {"name": p["name"], "description": p["description"]}
            for p in MCP_PROMPTS
        ],
    }


def save_mcp_config(
    session: Session,
    *,
    enabled: bool | None = None,
    auth_token: str | None = None,
    clear_auth_token: bool = False,
) -> dict[str, Any]:
    current = get_effective_mcp_settings(session)
    next_enabled = current.enabled if enabled is None else bool(enabled)

    if clear_auth_token:
        next_token = ""
    elif auth_token is not None and auth_token.strip():
        next_token = auth_token.strip()
    else:
        next_token = current.auth_token

    payload = json.dumps(
        {"enabled": next_enabled, "auth_token": next_token},
        ensure_ascii=False,
    )
    now_iso = utcnow().isoformat()
    row = session.get(SystemSettingORM, MCP_CONFIG_KEY)
    if row is None:
        row = SystemSettingORM(key=MCP_CONFIG_KEY, value_json=payload, updated_at=now_iso)
        session.add(row)
    else:
        row.value_json = payload
        row.updated_at = now_iso
    session.commit()
    return get_mcp_config_view(session)


def rotate_mcp_token(session: Session) -> dict[str, Any]:
    new_token = f"ls_mcp_{secrets.token_urlsafe(24)}"
    view = save_mcp_config(session, auth_token=new_token)
    return {"auth_token": new_token, "config": view}


def verify_mcp_bearer_token(session: Session, auth_header: str | None) -> bool:
    effective = get_effective_mcp_settings(session)
    if not effective.auth_token:
        return True
    if not auth_header:
        return False
    parts = auth_header.strip().split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return False
    provided = parts[1].strip()
    return bool(provided) and hmac.compare_digest(provided, effective.auth_token)


def probe_mcp_server(session: Session) -> dict[str, Any]:
    effective = get_effective_mcp_settings(session)
    started = time.perf_counter()
    server = LogSentinelMcpServer()

    init_resp = server.handle_payload(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": DEFAULT_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "logsentinel-self-test", "version": "1.0.0"},
            },
        },
        session,
    )
    tools_resp = server.handle_payload(
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, session
    )
    resources_resp = server.handle_payload(
        {"jsonrpc": "2.0", "id": 3, "method": "resources/list"}, session
    )
    prompts_resp = server.handle_payload(
        {"jsonrpc": "2.0", "id": 4, "method": "prompts/list"}, session
    )
    latency_ms = max(0, int((time.perf_counter() - started) * 1000))

    init_result = init_resp.get("result", {}) if isinstance(init_resp, dict) else {}
    server_info = init_result.get("serverInfo", {})
    tool_count = len((tools_resp or {}).get("result", {}).get("tools", [])) if isinstance(tools_resp, dict) else 0
    resource_count = (
        len((resources_resp or {}).get("result", {}).get("resources", []))
        if isinstance(resources_resp, dict)
        else 0
    )
    prompt_count = (
        len((prompts_resp or {}).get("result", {}).get("prompts", []))
        if isinstance(prompts_resp, dict)
        else 0
    )

    if not effective.enabled:
        return {
            "ok": False,
            "latency_ms": latency_ms,
            "protocol_version": str(init_result.get("protocolVersion") or DEFAULT_PROTOCOL_VERSION),
            "server_name": str(server_info.get("name") or "logsentinel-mcp"),
            "server_version": str(server_info.get("version") or ""),
            "tool_count": tool_count,
            "resource_count": resource_count,
            "prompt_count": prompt_count,
            "message": "MCP 服务当前已停用，外部 Agent 调用 /mcp 将返回 503",
        }

    return {
        "ok": True,
        "latency_ms": latency_ms,
        "protocol_version": str(init_result.get("protocolVersion") or DEFAULT_PROTOCOL_VERSION),
        "server_name": str(server_info.get("name") or "logsentinel-mcp"),
        "server_version": str(server_info.get("version") or ""),
        "tool_count": tool_count,
        "resource_count": resource_count,
        "prompt_count": prompt_count,
        "message": f"MCP服务器已就绪，共 {tool_count} 个工具 / {resource_count} 个资源 / {prompt_count} 个提示词",
    }


__all__ = [
    "EffectiveMcpSettings",
    "MCP_CONFIG_KEY",
    "MCP_ENDPOINT_PATH",
    "MCP_STDIO_COMMAND",
    "get_effective_mcp_settings",
    "get_mcp_config_view",
    "probe_mcp_server",
    "rotate_mcp_token",
    "save_mcp_config",
    "verify_mcp_bearer_token",
]
