"""实时回放路由：剧本发现、启动与暂停 / 恢复 / 停止控制。

全部状态由进程级单例 :class:`app.services.replay_service.ReplayService` 持有，
路由层只做「dict → Schema 校验」与错误码映射：

* 剧本不存在 / 会话不存在 → 404；
* 倍速非法 → 400（Schema 层已先拦截，此处为服务层防御的兜底映射）。
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException

from app.schemas.api import ReplaySessionSchema, ReplayStartRequest, ScenarioManifestSchema
from app.services.replay_service import ReplayService, get_replay_service

router = APIRouter(tags=["replay"])


def _session_or_404(session_id: str) -> ReplaySessionSchema:
    """取会话快照；未知会话 404。"""
    payload = get_replay_service().get_session(session_id)
    if payload is None:
        raise HTTPException(status_code=404, detail=f"回放会话不存在: {session_id}")
    return ReplaySessionSchema.model_validate(payload)


def _control(action: str, session_id: str) -> ReplaySessionSchema:
    """对会话执行 ``pause`` / ``resume`` / ``stop`` 并返回最新快照。"""
    service: ReplayService = get_replay_service()
    handler = getattr(service, action)
    payload = handler(session_id)
    if payload is None:
        raise HTTPException(status_code=404, detail=f"回放会话不存在: {session_id}")
    return ReplaySessionSchema.model_validate(payload)


@router.get("/replay/scenarios", response_model=list[ScenarioManifestSchema])
def list_scenarios() -> list[ScenarioManifestSchema]:
    """列出 ``datasets/scenarios/*/manifest.json`` 描述的内置剧本。"""
    service = get_replay_service()
    return [
        ScenarioManifestSchema.model_validate(manifest)
        for manifest in service.list_scenarios()
    ]


@router.post("/replay/start", response_model=ReplaySessionSchema)
def start_replay(payload: ReplayStartRequest) -> ReplaySessionSchema:
    """启动一次剧本回放（``speed=0`` 极速同步完成，其余倍速后台流式推进）。"""
    service = get_replay_service()
    try:
        created = service.start_replay(payload.scenario_id, payload.speed)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return ReplaySessionSchema.model_validate(created)


@router.get("/replay/{session_id}", response_model=ReplaySessionSchema)
def get_replay_session(session_id: str) -> ReplaySessionSchema:
    """返回回放会话的最新进度快照。"""
    return _session_or_404(session_id)


@router.post("/replay/{session_id}/pause", response_model=ReplaySessionSchema)
def pause_replay(session_id: str) -> ReplaySessionSchema:
    """暂停回放（运行态 → paused，后台线程在下一块边界挂起）。"""
    return _control("pause", session_id)


@router.post("/replay/{session_id}/resume", response_model=ReplaySessionSchema)
def resume_replay(session_id: str) -> ReplaySessionSchema:
    """恢复已暂停的回放。"""
    return _control("resume", session_id)


@router.post("/replay/{session_id}/stop", response_model=ReplaySessionSchema)
def stop_replay(session_id: str) -> ReplaySessionSchema:
    """停止回放（后台线程在下一块边界安全退出并标记批次状态）。"""
    return _control("stop", session_id)


__all__ = ["router"]
