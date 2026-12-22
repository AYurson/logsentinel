"""MCP Streamable HTTP 传输路由（``/mcp``）与配置管理路由（``/api/v1/system/mcp-config``）。"""

from __future__ import annotations

from uuid import uuid4

from fastapi import APIRouter, Depends, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.mcp.server import LogSentinelMcpServer
from app.schemas.api import (
    McpConfigTestResultSchema,
    McpConfigUpdateRequest,
    McpConfigViewSchema,
    McpTokenRotateResponse,
)
from app.services.mcp_config_service import (
    get_effective_mcp_settings,
    get_mcp_config_view,
    probe_mcp_server,
    rotate_mcp_token,
    save_mcp_config,
    verify_mcp_bearer_token,
)

transport_router = APIRouter(tags=["mcp"])
admin_router = APIRouter(tags=["system"])

_SESSION_HEADER = "Mcp-Session-Id"
_server = LogSentinelMcpServer()
_active_sessions: set[str] = set()


def _check_access(request: Request, session: Session) -> Response | None:
    settings = get_effective_mcp_settings(session)
    if not settings.enabled:
        return JSONResponse(
            status_code=503,
            content={
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32000, "message": "MCP server is disabled"},
            },
        )
    if not verify_mcp_bearer_token(session, request.headers.get("Authorization")):
        return JSONResponse(
            status_code=401,
            headers={"WWW-Authenticate": "Bearer"},
            content={
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32001, "message": "Unauthorized: invalid or missing Bearer token"},
            },
        )
    return None


@transport_router.post("/mcp", include_in_schema=True)
async def mcp_post(request: Request, session: Session = Depends(get_db)) -> Response:
    """MCP Streamable HTTP 入口（JSON-RPC 2.0）。"""
    denied = _check_access(request, session)
    if denied is not None:
        return denied

    try:
        payload = await request.json()
    except Exception:  # noqa: BLE001
        return JSONResponse(
            status_code=400,
            content={
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": "Parse error: invalid JSON body"},
            },
        )

    session_id = request.headers.get(_SESSION_HEADER)
    is_init = isinstance(payload, dict) and payload.get("method") == "initialize"
    if is_init and not session_id:
        session_id = f"mcp_{uuid4().hex}"
        _active_sessions.add(session_id)
    elif session_id:
        _active_sessions.add(session_id)

    response_payload = _server.handle_payload(payload, session)
    headers = {_SESSION_HEADER: session_id} if session_id else {}

    if response_payload is None:
        return Response(status_code=202, headers=headers)
    return JSONResponse(status_code=200, content=response_payload, headers=headers)


@transport_router.get("/mcp", include_in_schema=False)
def mcp_get() -> Response:
    """本服务不主动推送服务端 SSE 流，按 Streamable HTTP 规范返回 405。"""
    return Response(status_code=405, headers={"Allow": "POST, DELETE"})


@transport_router.delete("/mcp", include_in_schema=False)
def mcp_delete(request: Request) -> Response:
    """关闭客户端 MCP 会话。"""
    session_id = request.headers.get(_SESSION_HEADER)
    if session_id:
        _active_sessions.discard(session_id)
    return Response(status_code=204)


# ---------------------------------------------------------------------------
# 管理 API（挂载于 /api/v1）
# ---------------------------------------------------------------------------


@admin_router.get("/system/mcp-config", response_model=McpConfigViewSchema)
def read_mcp_config(session: Session = Depends(get_db)) -> McpConfigViewSchema:
    return McpConfigViewSchema.model_validate(get_mcp_config_view(session))


@admin_router.put("/system/mcp-config", response_model=McpConfigViewSchema)
def update_mcp_config(
    payload: McpConfigUpdateRequest,
    session: Session = Depends(get_db),
) -> McpConfigViewSchema:
    view = save_mcp_config(
        session,
        enabled=payload.enabled,
        auth_token=payload.auth_token,
        clear_auth_token=payload.clear_auth_token,
    )
    return McpConfigViewSchema.model_validate(view)


@admin_router.post("/system/mcp-config/rotate-token", response_model=McpTokenRotateResponse)
def rotate_token(session: Session = Depends(get_db)) -> McpTokenRotateResponse:
    return McpTokenRotateResponse.model_validate(rotate_mcp_token(session))


@admin_router.post("/system/mcp-config/test", response_model=McpConfigTestResultSchema)
def test_mcp(session: Session = Depends(get_db)) -> McpConfigTestResultSchema:
    return McpConfigTestResultSchema.model_validate(probe_mcp_server(session))


__all__ = ["admin_router", "transport_router"]
