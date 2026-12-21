"""日志接入路由：上传 / 推送 / 批次列举与删除。

一次上传的写入序列完全交给 :class:`app.engine.pipeline.IngestionPipeline`：
``load_rules_with_overrides`` 先套用库内用户覆写（启停 / 调参），管道再同步规则入库、
建批次、解析、规则评估、攻击链关联并统一 commit——API 层只负责文件解码、来源类型
识别与结果统计。

``source_type='auto'`` 时按「内容置信度识别 → 文件名兜底」两段式判定；两者都失败即
400 并点名文件，不做静默降级（错配解析器会把整份日志解析成 0 条事件且无迹可循）。
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from functools import cached_property
from hashlib import sha256
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import get_db
from app.domain.models import utcnow
from app.engine.pipeline import IngestionPipeline
from app.engine.rule_loader import load_rules_with_overrides
from app.parsers.base import ParseContext
from app.parsers.registry import ParserRegistry, create_default_registry
from app.repositories.batch_repo import BatchRepository
from app.schemas.api import (
    BatchSummarySchema,
    ClearBatchesResultSchema,
    DuplicateAction,
    DuplicateCheckResultSchema,
    IngestFileResultSchema,
    IngestPushRequest,
    IngestUploadResultSchema,
)
from app.services.replay_service import get_replay_service, resolve_backend_path

router = APIRouter(tags=["ingest"])

#: 合法来源类型（与 ``app.domain.models.SourceType`` 一致）。
_KNOWN_SOURCE_TYPES: tuple[str, ...] = ("auth", "syslog", "auditd", "logcat")

#: 内容识别失败时的文件名兜底映射（剧本 / 常见日志命名）。
_FILENAME_HINTS: dict[str, str] = {
    "auth.log": "auth",
    "auth": "auth",
    "secure": "auth",
    "syslog": "syslog",
    "messages": "syslog",
    "audit.log": "auditd",
    "auditd": "auditd",
    "logcat": "logcat",
}

#: 允许的平台标识。
_KNOWN_PLATFORMS: tuple[str, ...] = ("linux", "android")


# ---------------------------------------------------------------------------
# 内部工具
# ---------------------------------------------------------------------------


_GITHUB_RAW_LINES_MARKER = '"rawLines":['


def _unwrap_github_html_lines(text: str, filename: str) -> list[str] | None:
    """兼容直接保存自 GitHub 文件详情页的日志（内嵌 JSON ``rawLines`` 数组）。

    若文件是 HTML 网页且内含 GitHub ``rawLines``，自动解包为真实日志行；
    若是普通 HTML 网页而非日志，直接抛出 400 提示用户上传原始日志文本。
    """
    head = text.lstrip()[:64].lower()
    if not (head.startswith("<!doctype html") or head.startswith("<html")):
        return None
    marker_idx = text.find(_GITHUB_RAW_LINES_MARKER)
    if marker_idx != -1:
        array_start = marker_idx + len(_GITHUB_RAW_LINES_MARKER) - 1
        try:
            decoded, _ = json.JSONDecoder().raw_decode(text, array_start)
            if isinstance(decoded, list) and all(isinstance(item, str) for item in decoded):
                return [item.rstrip("\r\n") for item in decoded]
        except json.JSONDecodeError:
            pass
    raise HTTPException(
        status_code=400,
        detail=f"文件 {filename!r} 是 HTML 网页而非纯文本日志，请下载原始日志文件（Raw）后重新上传",
    )


def _read_lines(upload: UploadFile, filename: str = "upload.log") -> list[str]:
    """把上传文件按 UTF-8 解码为行列表（非法字节替换而非抛错，并兼容 GitHub 网页包装）。"""
    raw = upload.file.read()
    if isinstance(raw, str):
        text = raw
    else:
        text = (raw or b"").decode("utf-8", errors="replace")
    unwrapped = _unwrap_github_html_lines(text, filename)
    if unwrapped is not None:
        return unwrapped
    return text.splitlines()


def _normalize_requested(requested: str | None) -> str:
    """规范化 ``source_type`` 表单值。"""
    value = (requested or "auto").strip().lower()
    if not value:
        return "auto"
    if value != "auto" and value not in _KNOWN_SOURCE_TYPES:
        raise HTTPException(
            status_code=400,
            detail=f"不支持的 source_type: {requested!r}（可选 auto / {' / '.join(_KNOWN_SOURCE_TYPES)}）",
        )
    return value


def _filename_hint(filename: str) -> str | None:
    """按文件名推断来源类型（内容识别失败时的兜底）。"""
    name = Path(filename or "").name.lower()
    for token, source_type in _FILENAME_HINTS.items():
        if token in name:
            return source_type
    return None


def _resolve_source_hint(
    registry: ParserRegistry,
    filename: str,
    lines: list[str],
    requested: str,
) -> str:
    """确定该文件的来源类型：显式指定 → 内容置信度识别 → 文件名兜底。"""
    if requested != "auto":
        return requested
    if lines:
        try:
            return registry.detect_and_get(lines).source_type.value
        except ValueError:
            pass
    hint = _filename_hint(filename)
    if hint is not None:
        return hint
    raise HTTPException(
        status_code=400,
        detail=f"无法识别日志格式: {filename!r}（请显式指定 source_type）",
    )


def _build_pipeline(session: Session, registry: ParserRegistry) -> IngestionPipeline:
    """按当前配置加载「YAML + 库内覆写」后的规则并构造管道。"""
    rules_dir = resolve_backend_path(get_settings().rules_dir)
    definitions = load_rules_with_overrides(rules_dir, session)
    return IngestionPipeline(session, registry, definitions)


@dataclass
class _Source:
    filename: str
    hint: str
    lines: list[str]
    registry: ParserRegistry
    push_name: str | None = None

    @cached_property
    def fingerprint(self) -> dict[str, Any]:
        return {
            "content_hash": sha256("\n".join(self.lines).encode("utf-8")).hexdigest(),
            "filename": self.filename,
            "source_type": self.hint,
            "line_count": len(self.lines),
        }

    @cached_property
    def stats(self) -> tuple[int, tuple[str, str] | None]:
        """只保留解析数量和首末条原文，跳过未解析行。"""
        parser = self.registry.get(self.hint)
        events = parser.parse_lines(self.lines, ParseContext(batch_id="pending"))
        if not events:
            return 0, None
        return len(events), (events[0].raw_log, events[-1].raw_log)

    def result(self, parsed: int) -> IngestFileResultSchema:
        return IngestFileResultSchema(
            filename=self.filename, source_type=self.hint, lines=len(self.lines),
            parsed=parsed, skipped=max(0, len(self.lines) - parsed),
        )


def _uploads(files: list[UploadFile], requested: str, registry: ParserRegistry) -> list[_Source]:
    if not files:
        raise HTTPException(status_code=400, detail="未提供任何文件")
    sources = []
    for upload in files:
        filename = Path(upload.filename or "upload.log").name
        lines = _read_lines(upload, filename)
        hint = _resolve_source_hint(registry, filename, lines, requested)
        sources.append(_Source(filename, hint, lines, registry))
    return sources


def _push(payload: IngestPushRequest, registry: ParserRegistry) -> _Source:
    return _Source(
        f"{payload.host}-{payload.source_type}.log", payload.source_type, payload.lines,
        registry, push_name=f"push-{payload.source_type}@{payload.host}",
    )


def _check(session: Session, sources: list[_Source], mode: str) -> DuplicateCheckResultSchema:
    repo = BatchRepository(session)
    match = repo.find_duplicate_batch([src.fingerprint for src in sources], mode=mode)
    if match is None:
        # 每个历史批次必须独立匹配同一文件的名称、事件数和首末条原文。
        for src in sources:
            names = (src.push_name,) if src.push_name else (src.filename, Path(src.filename).stem)
            count, edges = src.stats
            candidate = repo.find_duplicate_batch(
                (), mode=mode, fallback_names=names, parsed_event_count=count, edge_raw_logs=edges
            )
            if candidate is None:
                continue
            batch, _ = candidate
            if match is None or (batch.created_at, batch.batch_id) > (
                match[0].created_at, match[0].batch_id
            ):
                match = batch, [src.filename]
            elif batch.batch_id == match[0].batch_id:
                match[1].append(src.filename)
    if match is None:
        return DuplicateCheckResultSchema(duplicate=False)
    return DuplicateCheckResultSchema(
        duplicate=True, existing_batch=BatchSummarySchema.model_validate(match[0]),
        matched_files=match[1],
    )


def _target(
    session: Session, sources: list[_Source], mode: str,
    action: DuplicateAction, batch_id: str | None,
) -> str | None:
    if action == "new":
        return None
    if batch_id:
        if BatchRepository(session).get(batch_id) is None:
            raise HTTPException(status_code=404, detail=f"批次不存在: {batch_id}")
        return batch_id
    existing = _check(session, sources, mode).existing_batch
    return existing.batch_id if existing else None


@router.post("/ingest/upload/check", response_model=DuplicateCheckResultSchema)
def check_upload(
    files: list[UploadFile] = File(...),
    source_type: str = Form("auto"),
    session: Session = Depends(get_db),
) -> DuplicateCheckResultSchema:
    sources = _uploads(files, _normalize_requested(source_type), create_default_registry())
    return _check(session, sources, "upload")


@router.post("/ingest/push/check", response_model=DuplicateCheckResultSchema)
def check_push(
    payload: IngestPushRequest, session: Session = Depends(get_db),
) -> DuplicateCheckResultSchema:
    return _check(session, [_push(payload, create_default_registry())], "push")


@router.post("/ingest/upload", response_model=IngestUploadResultSchema)
def upload_logs(
    files: list[UploadFile] = File(..., description="待分析的日志文件（可多选）"),
    source_type: str = Form("auto"),
    batch_name: str | None = Form(None),
    platform: str = Form("linux"),
    duplicate_action: DuplicateAction = Form("new"),
    target_batch_id: str | None = Form(None),
    session: Session = Depends(get_db),
) -> IngestUploadResultSchema:
    """同步完成「解析 → 检测 → 关联」，一次请求产出事件 / 告警 / 攻击链。"""
    requested = _normalize_requested(source_type)
    platform_value = (platform or "linux").strip().lower()
    if platform_value not in _KNOWN_PLATFORMS:
        raise HTTPException(
            status_code=400,
            detail=f"不支持的 platform: {platform!r}（应为 {' / '.join(_KNOWN_PLATFORMS)}）",
        )
    started_at = utcnow()
    registry = create_default_registry()
    sources = _uploads(files, requested, registry)
    target = _target(session, sources, "upload", duplicate_action, target_batch_id)
    file_results = [src.result(src.stats[0]) for src in sources]
    if platform_value == "linux" and all(src.hint == "logcat" for src in sources):
        platform_value = "android"

    result = _build_pipeline(session, registry).ingest_sources(
        (batch_name or "").strip() or sources[0].filename,
        [(src.hint, src.lines) for src in sources if src.lines],
        mode="upload",
        platform=platform_value,
        target_batch_id=target,
        fingerprints=[src.fingerprint for src in sources],
    )
    return IngestUploadResultSchema(
        batch_id=result.batch_id,
        appended=target is not None,
        files=file_results,
        total_events=result.events_ingested,
        total_alerts=result.alerts_created,
        total_incidents=result.incidents_created,
        started_at=started_at,
        completed_at=utcnow(),
    )


@router.post("/ingest/push", response_model=IngestUploadResultSchema)
def push_logs(
    payload: IngestPushRequest,
    session: Session = Depends(get_db),
) -> IngestUploadResultSchema:
    """接入客户端直推的日志行（Android / 自定义采集器）。"""
    started_at = utcnow()
    registry = create_default_registry()
    src = _push(payload, registry)
    target = _target(session, [src], "push", payload.duplicate_action, payload.target_batch_id)
    result = _build_pipeline(session, registry).ingest_sources(
        src.push_name or src.filename,
        [(src.hint, src.lines)],
        mode="push",
        platform=payload.platform,
        default_host=payload.host,
        target_batch_id=target,
        fingerprints=[src.fingerprint],
    )
    return IngestUploadResultSchema(
        batch_id=result.batch_id,
        appended=target is not None,
        files=[src.result(result.events_ingested)],
        total_events=result.events_ingested,
        total_alerts=result.alerts_created,
        total_incidents=result.incidents_created,
        started_at=started_at,
        completed_at=utcnow(),
    )


@router.delete("/batches", response_model=ClearBatchesResultSchema)
def clear_batches(session: Session = Depends(get_db)) -> ClearBatchesResultSchema:
    get_replay_service().stop_all()
    deleted_count = BatchRepository(session).clear_all()
    session.commit()
    return ClearBatchesResultSchema(cleared=True, deleted_count=deleted_count)


@router.get("/batches", response_model=list[BatchSummarySchema])
def list_batches(session: Session = Depends(get_db)) -> list[BatchSummarySchema]:
    """列出全部历史批次（``created_at`` 倒序，最新在前）。"""
    rows = BatchRepository(session).list_all()
    return [BatchSummarySchema.model_validate(row) for row in rows]


@router.delete("/batches/{batch_id}")
def delete_batch(batch_id: str, session: Session = Depends(get_db)) -> dict[str, object]:
    """删除批次及其事件 / 告警 / 攻击链（ORM 级联）；不存在返 404。"""
    repo = BatchRepository(session)
    if not repo.delete(batch_id):
        raise HTTPException(status_code=404, detail=f"批次不存在: {batch_id}")
    session.commit()
    return {"deleted": True, "batch_id": batch_id}


__all__ = ["router"]
