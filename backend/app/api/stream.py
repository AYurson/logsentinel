"""SSE 实时事件流与系统能力探测路由。

``GET /stream/events``
    订阅进程内 :data:`app.core.sse.event_bus`，把后台回放线程广播的
    ``replay_progress`` / ``alert_created`` / ``incident_updated`` / ``replay_completed``
    实时推给前端。首帧立即下发注释帧 ``: ping``（兼顾「连接已建立」与「代理不断流」）；
    空闲超过 ``_HEARTBEAT_SECONDS`` 时重复下发心跳注释，保证长连接不被中间层掐断。
    客户端断开时 Starlette 取消生成器，``finally`` 里 ``aclose()`` 订阅，队列自动出清。
    ``once=true`` 只发首帧即结束——便于自动化测试快速验证 SSE 响应头与流式语义。

``GET /system/capabilities``
    返回 4 个注册解析器的就绪状态与 LLM 联调状态。LLM 只暴露 ``model`` / ``base_url``，
    **绝不返回 ``api_key``**（凭据永不出网）。
"""

from __future__ import annotations

from collections.abc import AsyncIterator

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.sse import SSEEventBus, event_bus
from app.mcp.server import MCP_TOOLS
from app.parsers.registry import create_default_registry
from app.schemas.api import (
    LlmCapabilitySchema,
    LlmConfigTestRequest,
    LlmConfigTestResultSchema,
    LlmConfigUpdateRequest,
    LlmConfigViewSchema,
    McpCapabilitySchema,
    ParserCapabilitySchema,
    SystemCapabilitiesSchema,
)
from app.services.llm_config_service import (
    get_effective_llm_settings,
    get_llm_config_view,
    save_llm_config,
    test_llm_connection,
)
from app.services.mcp_config_service import MCP_ENDPOINT_PATH, get_effective_mcp_settings

router = APIRouter(tags=["stream"])

#: SSE 心跳间隔（秒）：空闲超过该时长即下发注释帧。
_HEARTBEAT_SECONDS = 15.0

#: SSE 连接建立 / 心跳帧。
_PING_FRAME = ": ping\n\n"

#: SSE 响应头：禁用缓冲，保证事件逐帧到达浏览器。
_SSE_HEADERS: dict[str, str] = {
    "Cache-Control": "no-cache",
    "Connection": "keep-alive",
    "X-Accel-Buffering": "no",
}


async def _event_stream(once: bool) -> AsyncIterator[str]:
    """把总线事件渲染成 SSE 帧；带心跳与断开清理。"""
    yield _PING_FRAME
    if once:
        return

    subscription = event_bus.subscribe(heartbeat_seconds=_HEARTBEAT_SECONDS)
    try:
        async for item in subscription:
            if item is None:
                yield _PING_FRAME
                continue
            yield SSEEventBus.format_sse(str(item["event"]), dict(item["data"]))
    finally:
        await subscription.aclose()


@router.get("/stream/events")
def stream_events(
    once: bool = Query(False, description="仅下发首帧连接确认后结束（自动化测试用）"),
) -> StreamingResponse:
    """订阅实时事件流（``text/event-stream``）。"""
    return StreamingResponse(
        _event_stream(once),
        media_type="text/event-stream",
        headers=dict(_SSE_HEADERS),
    )


@router.get("/system/capabilities", response_model=SystemCapabilitiesSchema)
def system_capabilities(session: Session = Depends(get_db)) -> SystemCapabilitiesSchema:
    """返回解析器平台能力矩阵与 LLM 联调状态（运行期配置即时生效，不含任何凭据）。"""
    settings = get_effective_llm_settings(session)
    registry = create_default_registry()

    parsers = [
        ParserCapabilitySchema(
            platform=info["platform"],
            source_type=info["source_type"],
            parser=info["parser_class"],
            status="ready" if info["platform"] == "linux" else "contract_reserved",
        )
        for info in registry.list_capabilities()
    ]

    llm = LlmCapabilitySchema(
        status="connected" if settings.llm_enabled else "unconfigured",
        model=settings.llm_model,
        base_url=settings.llm_base_url,
    )
    mcp_settings = get_effective_mcp_settings(session)
    mcp = McpCapabilitySchema(
        enabled=mcp_settings.enabled,
        endpoint_path=MCP_ENDPOINT_PATH,
        auth_required=bool(mcp_settings.auth_token),
        tool_count=len(MCP_TOOLS),
    )
    return SystemCapabilitiesSchema(parsers=parsers, llm=llm, mcp=mcp)


@router.get("/system/llm-config", response_model=LlmConfigViewSchema)
def read_llm_config(session: Session = Depends(get_db)) -> LlmConfigViewSchema:
    """读取当前生效的 LLM 配置（``api_key`` 仅以掩码形式返回）。"""
    return LlmConfigViewSchema.model_validate(get_llm_config_view(session))


@router.put("/system/llm-config", response_model=LlmConfigViewSchema)
def update_llm_config(
    payload: LlmConfigUpdateRequest,
    session: Session = Depends(get_db),
) -> LlmConfigViewSchema:
    """持久化前端提交的 LLM 端点配置（立即对研判与能力探测生效）。"""
    try:
        view = save_llm_config(
            session,
            base_url=payload.base_url,
            model=payload.model,
            timeout=payload.timeout,
            api_key=payload.api_key,
            clear_api_key=payload.clear_api_key,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return LlmConfigViewSchema.model_validate(view)


@router.post("/system/llm-config/test", response_model=LlmConfigTestResultSchema)
def probe_llm_config(
    payload: LlmConfigTestRequest,
    session: Session = Depends(get_db),
) -> LlmConfigTestResultSchema:
    """对给定（或已生效）配置做一次最小 OpenAI 兼容连通性探测。"""
    try:
        result = test_llm_connection(
            session,
            base_url=payload.base_url,
            api_key=payload.api_key,
            model=payload.model,
            timeout=payload.timeout,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return LlmConfigTestResultSchema.model_validate(result)


__all__ = ["router"]
