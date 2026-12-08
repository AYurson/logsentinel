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

import asyncio
from collections.abc import AsyncIterator

from fastapi import APIRouter, Query
from fastapi.responses import StreamingResponse

from app.core.config import get_settings
from app.core.sse import SSEEventBus, event_bus
from app.parsers.registry import create_default_registry
from app.schemas.api import (
    LlmCapabilitySchema,
    ParserCapabilitySchema,
    SystemCapabilitiesSchema,
)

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

    subscription = event_bus.subscribe()
    try:
        while True:
            try:
                item = await asyncio.wait_for(anext(subscription), timeout=_HEARTBEAT_SECONDS)
            except (asyncio.TimeoutError, TimeoutError):
                yield _PING_FRAME
                continue
            except StopAsyncIteration:
                return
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
def system_capabilities() -> SystemCapabilitiesSchema:
    """返回解析器平台能力矩阵与 LLM 联调状态（不含任何凭据）。"""
    settings = get_settings()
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
    return SystemCapabilitiesSchema(parsers=parsers, llm=llm)


__all__ = ["router"]
