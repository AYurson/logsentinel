"""SSE（Server-Sent Events）内存发布订阅总线。

设计目标
--------
* **零外部依赖**：纯标准库 ``asyncio.Queue`` 实现，进程内广播，适配单实例演示部署；
* **异步与同步双通道**：
  - ``publish()`` 供事件循环内协程直接调用；
  - ``publish_sync()`` 供后台线程 / 同步管道调用，通过
    ``loop.call_soon_threadsafe`` 把投递动作安全地调度回订阅者所在的事件循环，
    避免跨线程操作 ``asyncio.Queue`` 造成数据竞争。
* **自动清理**：订阅者断开（消费方 ``break`` / 连接关闭）时异步生成器进入 ``finally``，
  自动把队列从订阅集合移除，杜绝内存泄漏。
* **统一序列化**：``format_sse()`` 输出标准 SSE 帧 ``event: <e>\\ndata: <json>\\n\\n``，
  JSON 序列化对 ``datetime`` / ``Enum`` 自动降级为字符串，避免广播期抛错。

对齐 ``docs/plan-phase3.md`` 第 2 节与 ``frontend/src/types/api.ts`` 的
``SSEEventType``（``replay_progress`` / ``alert_created`` / ``incident_updated`` /
``replay_completed``）。
"""

from __future__ import annotations

import asyncio
import json
from datetime import datetime
from enum import Enum
from typing import Any, AsyncIterator


def _json_default(value: Any) -> Any:
    """``json.dumps`` 兜底：``datetime`` → ISO-8601，``Enum`` → 原始值。"""
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, Enum):
        return value.value
    raise TypeError(f"无法序列化为 JSON 的对象: {type(value).__name__}")


class SSEEventBus:
    """进程内发布订阅总线：一对多广播，每个订阅者一条独立队列。"""

    def __init__(self) -> None:
        #: 订阅者队列 → 其所属事件循环（同步投递需回到正确的 loop 线程）。
        self._subscribers: dict[asyncio.Queue[dict[str, Any]], asyncio.AbstractEventLoop] = {}

    @property
    def subscriber_count(self) -> int:
        """当前在线订阅者数量（供健康检查 / 运维观测）。"""
        return len(self._subscribers)

    def subscribe(
        self, *, heartbeat_seconds: float | None = None
    ) -> AsyncIterator[dict[str, Any] | None]:
        """订阅事件流（调用时立即注册订阅队列，消除首帧前竞态）。

        产出形如 ``{"event": "<name>", "data": {...}}`` 的字典，供路由层转成 SSE 帧。
        当传入 ``heartbeat_seconds`` 且在超时内无新消息时，直接产出 ``None`` 供路由层下发心跳，
        避免在外部用 ``asyncio.wait_for(anext(...))`` 误取消生成器导致每 15s 断连。
        消费方退出 ``async for`` 或 ``aclose()`` 后订阅队列会被自动清理。
        """
        loop = asyncio.get_running_loop()
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        self._subscribers[queue] = loop

        async def _stream() -> AsyncIterator[dict[str, Any] | None]:
            try:
                while True:
                    if heartbeat_seconds is None:
                        yield await queue.get()
                    else:
                        try:
                            yield await asyncio.wait_for(queue.get(), timeout=heartbeat_seconds)
                        except (asyncio.TimeoutError, TimeoutError):
                            yield None
            finally:
                self._subscribers.pop(queue, None)

        return _stream()

    async def publish(self, event: str, data: dict[str, Any]) -> None:
        """在事件循环内广播一条事件（协程上下文使用）。"""
        payload = {"event": event, "data": data}
        for queue in list(self._subscribers):
            queue.put_nowait(payload)

    def publish_sync(self, event: str, data: dict[str, Any]) -> None:
        """在后台线程 / 同步上下文安全广播一条事件。

        对每个订阅者，优先通过其事件循环的 ``call_soon_threadsafe`` 投递；若所属
        loop 已关闭（连接断开但生成器尚未清理），则静默丢弃该订阅者。
        """
        payload = {"event": event, "data": data}
        for queue, loop in list(self._subscribers.items()):
            try:
                if loop.is_closed():
                    self._subscribers.pop(queue, None)
                    continue
                loop.call_soon_threadsafe(queue.put_nowait, payload)
            except RuntimeError:
                # loop 已停止 / 关闭：视为该订阅者失效，移除即可。
                self._subscribers.pop(queue, None)

    @staticmethod
    def format_sse(event: str, data: dict[str, Any]) -> str:
        """把 ``(event, data)`` 渲染为标准 SSE 文本帧。"""
        serialized = json.dumps(data, ensure_ascii=False, default=_json_default)
        return f"event: {event}\ndata: {serialized}\n\n"


#: 全局单例：进程内所有广播方 / 订阅方共享同一条总线。
event_bus = SSEEventBus()


__all__ = ["SSEEventBus", "event_bus"]
