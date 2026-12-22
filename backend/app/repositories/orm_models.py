"""SQLAlchemy 2.0 ORM 表定义（严格对齐 ``docs/architecture.md`` 第 6 节）。

8 张表：
    1. ``ingest_batches``   批次
    2. ``normalized_events`` 归一化事件（+ 2 个复合索引）
    3. ``rules``            检测规则
    4. ``alerts``           原子 / 聚合告警（+ 1 个复合索引）
    5. ``incidents``        跨日志攻击链事件（+ 1 个复合索引）
    6. ``alert_events``     告警 ↔ 证据事件关联（复合主键）
    7. ``system_settings``  系统运行期设置（KV，如自定义 LLM 端点）
    8. ``batch_source_fingerprints`` 日志来源指纹

4 个关键查询索引：
    ``idx_events_batch_ts`` / ``idx_events_source_domain`` /
    ``idx_alerts_incident_sev`` / ``idx_incidents_batch_status``

所有时间列使用 timezone-aware UTC 默认值（``app.domain.models.utcnow``）。
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base
from app.domain.models import utcnow


class IngestBatchORM(Base):
    """导入 / 回放批次：一次日志上传或一次剧本回放对应一条记录。"""

    __tablename__ = "ingest_batches"

    batch_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(255), default="", server_default="")
    mode: Mapped[str] = mapped_column(String(32), default="upload", server_default="upload")
    platform: Mapped[str] = mapped_column(String(32), default="linux", server_default="linux")
    status: Mapped[str] = mapped_column(String(32), default="pending", server_default="pending")
    total_events: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    total_alerts: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), default=None)

    events: Mapped[list["NormalizedEventORM"]] = relationship(
        back_populates="batch", cascade="all, delete-orphan", passive_deletes=False
    )
    alerts: Mapped[list["AlertORM"]] = relationship(
        back_populates="batch", cascade="all, delete-orphan"
    )
    incidents: Mapped[list["IncidentORM"]] = relationship(
        back_populates="batch", cascade="all, delete-orphan"
    )


class BatchSourceFingerprintORM(Base):
    """按批次保存解包后的日志内容指纹。"""

    __tablename__ = "batch_source_fingerprints"
    __table_args__ = (
        UniqueConstraint("batch_id", "content_hash", name="uq_batch_source_hash"),
        Index("idx_source_fp_hash", "content_hash"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    batch_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("ingest_batches.batch_id", ondelete="CASCADE"),
        nullable=False, index=True,
    )
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    filename: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    source_type: Mapped[str] = mapped_column(String(32), default="", nullable=False)
    line_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )


class NormalizedEventORM(Base):
    """统一归一化事件（平台无关，一期 Linux + 二期 Android 共用）。"""

    __tablename__ = "normalized_events"
    __table_args__ = (
        Index("idx_events_batch_ts", "batch_id", "timestamp"),
        Index("idx_events_source_domain", "source_type", "risk_domain", "timestamp"),
    )

    event_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    batch_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("ingest_batches.batch_id", ondelete="CASCADE"), nullable=False
    )
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False, index=False
    )
    platform: Mapped[str] = mapped_column(String(32), nullable=False)
    source_type: Mapped[str] = mapped_column(String(32), nullable=False)
    host: Mapped[str] = mapped_column(String(255), nullable=False)
    actor_user: Mapped[str | None] = mapped_column(String(255), default=None)
    actor_process: Mapped[str | None] = mapped_column(String(255), default=None)
    actor_pid: Mapped[int | None] = mapped_column(Integer, default=None)
    source_ip: Mapped[str | None] = mapped_column(String(64), default=None)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_type: Mapped[str] = mapped_column(String(32), nullable=False)
    resource_target: Mapped[str | None] = mapped_column(String(512), default=None)
    outcome: Mapped[str] = mapped_column(String(32), default="unknown", server_default="unknown")
    risk_domain: Mapped[str] = mapped_column(String(32), default="neutral", server_default="neutral")
    severity_hint: Mapped[str | None] = mapped_column(String(16), default=None)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    raw_log: Mapped[str] = mapped_column(Text, default="", server_default="")
    line_number: Mapped[int] = mapped_column(Integer, default=0, server_default="0")

    batch: Mapped["IngestBatchORM"] = relationship(back_populates="events")


class RuleORM(Base):
    """YAML 检测规则在库内的运行期镜像（支持前端在线启停与调参）。"""

    __tablename__ = "rules"

    rule_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    platform: Mapped[str] = mapped_column(String(32), default="linux", server_default="linux")
    risk_domain: Mapped[str] = mapped_column(String(32), default="neutral", server_default="neutral")
    severity: Mapped[str] = mapped_column(String(16), default="medium", server_default="medium")
    rule_type: Mapped[str] = mapped_column(String(32), default="single", server_default="single")
    stage: Mapped[str | None] = mapped_column(String(64), default=None)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, server_default="1")
    config_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    description: Mapped[str] = mapped_column(Text, default="", server_default="")
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )

    alerts: Mapped[list["AlertORM"]] = relationship(back_populates="rule")


class IncidentORM(Base):
    """跨日志攻击链事件（多阶段关联后的聚合体）。"""

    __tablename__ = "incidents"
    __table_args__ = (Index("idx_incidents_batch_status", "batch_id", "status", "severity"),)

    incident_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    batch_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("ingest_batches.batch_id", ondelete="CASCADE"), nullable=False
    )
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    risk_domain: Mapped[str] = mapped_column(String(32), default="neutral", server_default="neutral")
    severity: Mapped[str] = mapped_column(String(16), default="medium", server_default="medium")
    status: Mapped[str] = mapped_column(String(32), default="open", server_default="open")
    host: Mapped[str | None] = mapped_column(String(255), default=None)
    stages_json: Mapped[list[Any]] = mapped_column(JSON, default=list)
    summary: Mapped[str] = mapped_column(Text, default="", server_default="")
    analysis_source: Mapped[str | None] = mapped_column(String(32), default=None)
    analysis_markdown: Mapped[str | None] = mapped_column(Text, default=None)
    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )

    batch: Mapped["IngestBatchORM"] = relationship(back_populates="incidents")
    alerts: Mapped[list["AlertORM"]] = relationship(back_populates="incident")
    remediations: Mapped[list["IncidentRemediationORM"]] = relationship(
        back_populates="incident", cascade="all, delete-orphan"
    )


class IncidentRemediationORM(Base):
    """外部 Agent（如通过 MCP）提交的结构化修复建议。"""

    __tablename__ = "incident_remediations"

    remediation_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    incident_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("incidents.incident_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    source: Mapped[str] = mapped_column(String(32), default="mcp_agent", server_default="mcp_agent")
    agent_name: Mapped[str] = mapped_column(
        String(128), default="external-agent", server_default="external-agent"
    )
    priority: Mapped[str] = mapped_column(String(16), default="high", server_default="high")
    summary: Mapped[str] = mapped_column(Text, default="", server_default="")
    steps_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    verification_steps_json: Mapped[list[str]] = mapped_column(JSON, default=list)
    proposed_status: Mapped[str | None] = mapped_column(String(32), default=None)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )

    incident: Mapped["IncidentORM"] = relationship(back_populates="remediations")


class AlertORM(Base):
    """单条匹配告警或滑动窗口聚合告警。"""

    __tablename__ = "alerts"
    __table_args__ = (Index("idx_alerts_incident_sev", "incident_id", "severity", "risk_domain"),)

    alert_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    batch_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("ingest_batches.batch_id", ondelete="CASCADE"), nullable=False
    )
    rule_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("rules.rule_id", ondelete="SET NULL"), default=None
    )
    incident_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("incidents.incident_id", ondelete="SET NULL"), default=None
    )
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    risk_domain: Mapped[str] = mapped_column(String(32), default="neutral", server_default="neutral")
    severity: Mapped[str] = mapped_column(String(16), default="medium", server_default="medium")
    stage: Mapped[str | None] = mapped_column(String(64), default=None)
    status: Mapped[str] = mapped_column(String(32), default="open", server_default="open")
    host: Mapped[str | None] = mapped_column(String(255), default=None)
    actor_summary: Mapped[str | None] = mapped_column(String(512), default=None)
    target_summary: Mapped[str | None] = mapped_column(String(512), default=None)
    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    event_count: Mapped[int] = mapped_column(Integer, default=1, server_default="1")
    detail_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)

    batch: Mapped["IngestBatchORM"] = relationship(back_populates="alerts")
    rule: Mapped["RuleORM | None"] = relationship(back_populates="alerts")
    incident: Mapped["IncidentORM | None"] = relationship(back_populates="alerts")


class AlertEventORM(Base):
    """告警 ↔ 证据原始日志行的多对多关联（复合主键）。"""

    __tablename__ = "alert_events"

    alert_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("alerts.alert_id", ondelete="CASCADE"), primary_key=True
    )
    event_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("normalized_events.event_id", ondelete="CASCADE"), primary_key=True
    )


class SystemSettingORM(Base):
    """系统运行期设置（KV）：承载自定义 LLM 端点等可视化配置。"""

    __tablename__ = "system_settings"

    key: Mapped[str] = mapped_column(String(128), primary_key=True)
    value_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    updated_at: Mapped[str] = mapped_column(String(64), nullable=False)


__all__ = [
    "AlertEventORM",
    "AlertORM",
    "BatchSourceFingerprintORM",
    "IncidentORM",
    "IncidentRemediationORM",
    "IngestBatchORM",
    "NormalizedEventORM",
    "RuleORM",
    "SystemSettingORM",
]
