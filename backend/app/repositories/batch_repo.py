"""批次仓储：``ingest_batches`` 表的创建、查询、统计回填与删除。

事务边界约定：本模块只做 ``flush()``（让主键与自增可见），提交时机由调用方
（``IngestionPipeline`` / API 层）决定，保证「解析 → 入库 → 告警 → 关联」是一次
原子写入，任一阶段失败都不会留下半成品批次。
"""

from __future__ import annotations

from typing import Any, Sequence
from uuid import uuid4

from sqlalchemy import delete, select
from sqlalchemy.dialects.sqlite import insert
from sqlalchemy.orm import Session

from app.repositories.orm_models import (
    BatchSourceFingerprintORM,
    IngestBatchORM,
    NormalizedEventORM,
)


def _new_batch_id() -> str:
    return f"bat_{uuid4().hex}"


class BatchRepository:
    """``ingest_batches`` 的仓储实现。"""

    def __init__(self, session: Session) -> None:
        self._session = session

    def create(
        self,
        name: str = "",
        mode: str = "upload",
        platform: str = "linux",
        *,
        batch_id: str | None = None,
        status: str = "pending",
    ) -> IngestBatchORM:
        """创建批次并 flush（主键立即可用，事务由调用方提交）。"""
        batch = IngestBatchORM(
            batch_id=batch_id or _new_batch_id(),
            name=name or "",
            mode=mode,
            platform=platform,
            status=status,
            total_events=0,
            total_alerts=0,
        )
        self._session.add(batch)
        self._session.flush()
        return batch

    def get(self, batch_id: str) -> IngestBatchORM | None:
        """按主键取批次；不存在返回 ``None``。"""
        return self._session.get(IngestBatchORM, batch_id)

    def list_all(self, *, limit: int | None = None, offset: int = 0) -> list[IngestBatchORM]:
        """按创建时间倒序列出批次（最新在前）。"""
        stmt = select(IngestBatchORM).order_by(
            IngestBatchORM.created_at.desc(), IngestBatchORM.batch_id.desc()
        )
        if offset:
            stmt = stmt.offset(offset)
        if limit is not None:
            stmt = stmt.limit(limit)
        return list(self._session.scalars(stmt).all())

    def update_stats(
        self,
        batch_id: str,
        *,
        total_events: int | None = None,
        total_alerts: int | None = None,
    ) -> IngestBatchORM:
        """回填批次的统计计数（缺省字段保持不变）。

        Raises:
            KeyError: 批次不存在。
        """
        batch = self._require(batch_id)
        if total_events is not None:
            batch.total_events = int(total_events)
        if total_alerts is not None:
            batch.total_alerts = int(total_alerts)
        self._session.flush()
        return batch

    def mark_completed(
        self, batch_id: str, *, status: str = "completed"
    ) -> IngestBatchORM:
        """标记批次完成并写入完成时间。"""
        from app.domain.models import utcnow

        batch = self._require(batch_id)
        batch.status = status
        batch.completed_at = utcnow()
        self._session.flush()
        return batch

    def clear_all(self) -> int:
        """由 SQLite 外键级联删除批次数据，rowcount 只统计父行。"""
        return self._session.execute(delete(IngestBatchORM)).rowcount

    def add_source_fingerprints(
        self, batch_id: str, fingerprints: Sequence[dict[str, Any]]
    ) -> None:
        if fingerprints:
            stmt = insert(BatchSourceFingerprintORM).on_conflict_do_nothing(
                index_elements=["batch_id", "content_hash"]
            )
            self._session.execute(stmt, [dict(fp, batch_id=batch_id) for fp in fingerprints])

    def find_duplicate_batch(
        self,
        fingerprints: Sequence[dict[str, Any]],
        *,
        mode: str,
        fallback_names: Sequence[str] = (),
        parsed_event_count: int | None = None,
        edge_raw_logs: tuple[str, str] | None = None,
    ) -> tuple[IngestBatchORM, list[str]] | None:
        """优先按内容取最新批次，仅对无指纹的历史批次核对名称、数量和首末行。"""
        fp = BatchSourceFingerprintORM
        batch = IngestBatchORM
        newest = (batch.created_at.desc(), batch.batch_id.desc())
        hashes = {item["content_hash"] for item in fingerprints}
        if hashes:
            match = self._session.scalar(
                select(batch).join(fp).where(fp.content_hash.in_(hashes))
                .order_by(*newest).limit(1)
            )
            if match is not None:
                matched = set(self._session.scalars(
                    select(fp.content_hash).where(
                        fp.batch_id == match.batch_id, fp.content_hash.in_(hashes)
                    )
                ))
                return match, [
                    item["filename"] for item in fingerprints if item["content_hash"] in matched
                ]

        if not fallback_names or (parsed_event_count or 0) <= 0 or edge_raw_logs is None:
            return None
        candidates = select(batch).where(
            batch.mode == mode,
            batch.name.in_(fallback_names),
            batch.total_events == parsed_event_count,
            ~select(fp.id).where(fp.batch_id == batch.batch_id).exists(),
        ).order_by(*newest)
        event = NormalizedEventORM
        for candidate in self._session.scalars(candidates):
            logs = select(event.raw_log).where(event.batch_id == candidate.batch_id).limit(1)
            edges = (
                self._session.scalar(logs.order_by(event.line_number)),
                self._session.scalar(logs.order_by(event.line_number.desc())),
            )
            if edges == edge_raw_logs:
                return candidate, [fingerprints[0]["filename"] if fingerprints else fallback_names[0]]
        return None

    def delete(self, batch_id: str) -> bool:
        """删除批次（ORM 级联清理其事件 / 告警 / 攻击链）。返回是否真的存在。"""
        batch = self.session_get(batch_id)
        if batch is None:
            return False
        self._session.delete(batch)
        self._session.flush()
        return True

    # ------------------------------------------------------------------ 内部工具

    def session_get(self, batch_id: str) -> IngestBatchORM | None:
        """``get`` 的语义化别名，供 ``delete`` 内部复用。"""
        return self._session.get(IngestBatchORM, batch_id)

    def _require(self, batch_id: str) -> IngestBatchORM:
        batch = self._session.get(IngestBatchORM, batch_id)
        if batch is None:
            raise KeyError(f"批次不存在: {batch_id!r}")
        return batch


__all__ = ["BatchRepository"]
