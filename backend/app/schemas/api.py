"""LogSentinel API Schema（Pydantic v2）。

与 frontend/src/types/api.ts 字段名、类型逐字对齐：
- 时间字段一律序列化为 ISO-8601 UTC 字符串（如 ``2026-12-01T02:14:09Z``）；
- 可空字段显式声明 ``| None = None``，序列化时输出 ``null``；
- 枚举使用字符串字面量联合类型（``Literal``），与前端字符串字面量无损互转。
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Annotated, Any, Generic, Literal, TypeVar

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, field_validator

# ---------------------------------------------------------------------------
# 领域枚举（api.ts 3.1 节）
# ---------------------------------------------------------------------------

Platform = Literal["linux", "android"]
SourceType = Literal["auth", "syslog", "auditd", "logcat"]
ActionType = Literal[
    "auth_failed",
    "auth_success",
    "privilege_escalation",
    "account_change",
    "process_exec",
    "service_anomaly",
    "file_read",
    "file_write",
    "device_access",
    "permission_use",
    "clipboard_read",
    "background_data_access",
    "system_event",
]
ResourceType = Literal[
    "host", "account", "file", "device", "process", "network", "permission"
]
OutcomeType = Literal["success", "failure", "unknown"]
RiskDomain = Literal["security", "privacy", "neutral"]
Severity = Literal["info", "low", "medium", "high", "critical"]
IncidentStatus = Literal[
    "open", "investigating", "confirmed", "false_positive", "resolved"
]
AlertStatus = Literal["open", "acknowledged", "resolved"]
# AttackStage 在前端为开放字符串联合（已确认取值 + string & {}），后端取 str。
AttackStage = str
DuplicateAction = Literal["new", "append"]
BatchMode = Literal["upload", "replay", "push"]
BatchStatus = Literal["pending", "running", "completed", "failed", "stopped"]
# 前端 RuleType 为 'single' | 'threshold' | 'correlation'；
# 引擎三阶段流水线含 sequence 型跨日志关联规则，后端契约按任务要求放宽为四值。
RuleType = Literal["single", "threshold", "sequence", "correlation"]
GraphNodeCategory = Literal["ip", "user", "process", "file", "device"]
AnalysisSource = Literal["openai_compatible", "template_fallback"]
ReplaySpeed = Literal[0, 1, 5, 20]
ReplayStatus = Literal["running", "paused", "stopped", "completed", "failed"]
ReportFormat = Literal["markdown", "html"]
ParserStatus = Literal["ready", "contract_reserved"]
LlmStatus = Literal["connected", "degraded", "unconfigured"]
RemediationPriority = Literal["immediate", "high", "medium", "low"]


# ---------------------------------------------------------------------------
# 时间序列化：datetime → ISO-8601 UTC 字符串（Z 后缀）
# ---------------------------------------------------------------------------


def _to_utc_iso(value: Any) -> Any:
    """接受 datetime / 其他可 isoformat 对象 / 字符串，统一输出 ISO-8601 UTC 字符串。"""
    if value is None or isinstance(value, str):
        return value
    if isinstance(value, datetime):
        dt = value
    elif hasattr(value, "isoformat"):
        return value.isoformat()
    else:
        return value
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


UtcIsoDateTime = Annotated[
    datetime | None,
    BeforeValidator(lambda v: _to_utc_iso(v) if v is not None else None),
]
"""可空时间字段别名：输入 datetime 或字符串，校验后为 ISO-8601 UTC 字符串。"""


class ApiModel(BaseModel):
    """全部 Schema 基类：支持 ORM 对象直读，datetime 字段经 UtcIsoDateTime 序列化。"""

    model_config = ConfigDict(from_attributes=True, populate_by_name=True)


# ---------------------------------------------------------------------------
# 健康检查（api.ts 7.4 / 8 节）
# ---------------------------------------------------------------------------


class HealthResponseSchema(ApiModel):
    status: Literal["ok"]
    app: str
    database: Literal["sqlite_wal"]


class ApiErrorSchema(ApiModel):
    """FastAPI HTTPException 错误体。"""

    detail: str


# ---------------------------------------------------------------------------
# 统一归一化事件（api.ts 3.1 节）
# ---------------------------------------------------------------------------


class NormalizedEventSchema(ApiModel):
    event_id: str
    batch_id: str
    timestamp: UtcIsoDateTime
    platform: Platform
    source_type: SourceType
    host: str
    actor_user: str | None = None
    actor_process: str | None = None
    actor_pid: int | None = None
    source_ip: str | None = None
    action: ActionType
    resource_type: ResourceType
    resource_target: str | None = None
    outcome: OutcomeType
    risk_domain: RiskDomain
    severity_hint: Severity
    metadata: dict[str, Any] = Field(default_factory=dict)
    raw_log: str
    line_number: int


# ---------------------------------------------------------------------------
# 批次、规则、告警、事件（api.ts 6.1 节）
# ---------------------------------------------------------------------------


class BatchSummarySchema(ApiModel):
    batch_id: str
    name: str
    mode: BatchMode
    platform: Platform
    status: BatchStatus
    total_events: int
    total_alerts: int
    created_at: UtcIsoDateTime
    completed_at: UtcIsoDateTime = None


class RuleMatchSchema(ApiModel):
    """单条规则的匹配条件（YAML ``match`` 段），字段全部可选。"""

    source_type: SourceType | list[SourceType] | None = None
    action: ActionType | list[ActionType] | None = None
    outcome: OutcomeType | None = None
    resource_target_glob: list[str] | None = None
    exclude_actor_process: list[str] | None = None


class RuleSequenceStageSchema(ApiModel):
    rule_ids: list[str]


class RuleSchema(ApiModel):
    rule_id: str
    name: str
    platform: Platform
    risk_domain: RiskDomain
    severity: Severity
    rule_type: RuleType
    stage: AttackStage | None = None
    enabled: bool
    description: str
    remediation: list[str] = Field(default_factory=list)
    match: RuleMatchSchema = Field(default_factory=RuleMatchSchema)
    group_by: list[str] | None = None
    window_seconds: int | None = None
    threshold: int | None = None
    cooldown_seconds: int | None = None
    link_keys: list[str] | None = None
    sequence_rules: list[RuleSequenceStageSchema] | None = None
    min_stages_matched: int | None = None
    hit_count: int | None = None
    updated_at: UtcIsoDateTime


class RuleUpdatePayload(ApiModel):
    """PATCH /api/v1/rules/{rule_id} 请求体：在线启停与参数微调。"""

    enabled: bool | None = None
    severity: Severity | None = None
    threshold: int | None = None
    window_seconds: int | None = None
    cooldown_seconds: int | None = None


class AlertSchema(ApiModel):
    alert_id: str
    batch_id: str
    rule_id: str
    incident_id: str | None = None
    title: str
    risk_domain: RiskDomain
    severity: Severity
    stage: AttackStage | None = None
    status: AlertStatus
    host: str
    actor_summary: str
    target_summary: str
    first_seen: UtcIsoDateTime
    last_seen: UtcIsoDateTime
    event_count: int
    detail: dict[str, Any] = Field(default_factory=dict)


class IncidentSchema(ApiModel):
    incident_id: str
    batch_id: str
    title: str
    risk_domain: RiskDomain
    severity: Severity
    status: IncidentStatus
    host: str
    stages: list[AttackStage] = Field(default_factory=list)
    summary: str
    alert_count: int
    remediation_count: int = 0
    rule_ids: list[str] = Field(default_factory=list)
    analysis_source: AnalysisSource | None = None
    analysis_markdown: str | None = None
    first_seen: UtcIsoDateTime
    last_seen: UtcIsoDateTime
    updated_at: UtcIsoDateTime


class AttackChainStepSchema(ApiModel):
    alert_id: str
    rule_id: str
    stage: AttackStage | None = None
    title: str
    timestamp: UtcIsoDateTime
    source_type: SourceType
    risk_domain: RiskDomain
    severity: Severity
    host: str
    actor: str | None = None
    target: str | None = None
    event_ids: list[str] = Field(default_factory=list)


class EvidenceLineSchema(ApiModel):
    event_id: str
    alert_id: str | None = None
    timestamp: UtcIsoDateTime
    source_type: SourceType
    line_number: int
    raw_log: str
    highlights: list[str] = Field(default_factory=list)


class RemediationStepSchema(ApiModel):
    title: str
    detail: str = ""
    command: str | None = None
    risk_note: str | None = None


class AgentRemediationSchema(ApiModel):
    remediation_id: str
    incident_id: str
    source: str
    agent_name: str
    priority: RemediationPriority
    summary: str
    steps: list[RemediationStepSchema] = Field(default_factory=list)
    verification_steps: list[str] = Field(default_factory=list)
    proposed_status: IncidentStatus | None = None
    created_at: UtcIsoDateTime


class IncidentDetailSchema(IncidentSchema):
    alerts: list[AlertSchema] = Field(default_factory=list)
    timeline: list[AttackChainStepSchema] = Field(default_factory=list)
    evidence: list[EvidenceLineSchema] = Field(default_factory=list)
    remediations: list[AgentRemediationSchema] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# 主体-资源关系图谱（api.ts 4.3 节）
# ---------------------------------------------------------------------------


class GraphNodeSchema(ApiModel):
    id: str
    name: str
    category: GraphNodeCategory
    value: int
    risk_domain: RiskDomain
    event_ids: list[str] = Field(default_factory=list)


class GraphLinkSchema(ApiModel):
    source: str
    target: str
    label: str
    value: int
    risk_domain: RiskDomain
    alert_ids: list[str] = Field(default_factory=list)


class GraphCategorySchema(ApiModel):
    name: GraphNodeCategory
    label: str


class IncidentGraphSchema(ApiModel):
    incident_id: str
    nodes: list[GraphNodeSchema] = Field(default_factory=list)
    links: list[GraphLinkSchema] = Field(default_factory=list)
    categories: list[GraphCategorySchema] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# 仪表盘与统计（api.ts 7.1 节）
# ---------------------------------------------------------------------------


class TimelinePointSchema(ApiModel):
    timestamp: UtcIsoDateTime
    security: int
    privacy: int


class TopSourceIpSchema(ApiModel):
    source_ip: str
    count: int
    risk_domain: RiskDomain
    last_seen: UtcIsoDateTime


class TopSensitiveResourceSchema(ApiModel):
    resource_target: str
    resource_type: ResourceType
    risk_domain: RiskDomain
    count: int


class SourceShareSchema(ApiModel):
    source_type: SourceType
    count: int
    ratio: float


class DashboardOverviewSchema(ApiModel):
    batch_id: str | None = None
    security_score: int = Field(ge=0, le=100)
    total_events: int
    security_alerts: int
    privacy_alerts: int
    high_severity_incidents: int
    timeline: list[TimelinePointSchema] = Field(default_factory=list)
    top_source_ips: list[TopSourceIpSchema] = Field(default_factory=list)
    top_sensitive_resources: list[TopSensitiveResourceSchema] = Field(default_factory=list)
    source_distribution: list[SourceShareSchema] = Field(default_factory=list)
    generated_at: UtcIsoDateTime


# ---------------------------------------------------------------------------
# 日志接入、回放与上报（api.ts 7.2 节）
# ---------------------------------------------------------------------------


class ScenarioFileSchema(ApiModel):
    source_type: SourceType
    filename: str
    lines: int


class ScenarioManifestSchema(ApiModel):
    scenario_id: str
    title: str
    description: str
    expected_alerts: list[str] = Field(default_factory=list)
    expected_incidents: int
    # line_counts 键为文件名（含 'auth.log' / 'syslog' / 'audit.log' / 'total'），值为行数
    line_counts: dict[str, int] = Field(default_factory=dict)
    platform: Platform | None = None
    is_baseline: bool | None = None


class ReplayStartRequest(ApiModel):
    scenario_id: str
    speed: ReplaySpeed

    @field_validator("speed")
    @classmethod
    def _validate_speed(cls, value: int) -> int:
        if value not in (0, 1, 5, 20):
            raise ValueError("speed 仅允许 0（极速全量导入）、1、5、20")
        return value


class ReplaySessionSchema(ApiModel):
    session_id: str
    batch_id: str
    scenario_id: str
    speed: ReplaySpeed
    status: ReplayStatus
    total_lines: int
    processed_lines: int
    started_at: UtcIsoDateTime
    updated_at: UtcIsoDateTime


class ClearBatchesResultSchema(ApiModel):
    cleared: bool
    deleted_count: int


class DuplicateCheckResultSchema(ApiModel):
    duplicate: bool
    existing_batch: BatchSummarySchema | None = None
    matched_files: list[str] = Field(default_factory=list)


class IngestFileResultSchema(ApiModel):
    filename: str
    source_type: SourceType
    lines: int
    parsed: int
    skipped: int


class IngestUploadResultSchema(ApiModel):
    batch_id: str
    appended: bool = False
    files: list[IngestFileResultSchema] = Field(default_factory=list)
    total_events: int
    total_alerts: int
    total_incidents: int
    started_at: UtcIsoDateTime
    completed_at: UtcIsoDateTime


class IngestPushRequest(ApiModel):
    platform: Platform
    source_type: SourceType
    host: str
    lines: list[str] = Field(default_factory=list)
    duplicate_action: DuplicateAction = "new"
    target_batch_id: str | None = None


# ---------------------------------------------------------------------------
# 处置与研判（api.ts 7.3 节）
# ---------------------------------------------------------------------------


class IncidentStatusUpdate(ApiModel):
    status: IncidentStatus
    note: str | None = None


class IncidentAnalysisSchema(ApiModel):
    incident_id: str
    analysis_source: AnalysisSource
    markdown: str
    model: str | None = None
    degraded_reason: str | None = None
    generated_at: UtcIsoDateTime


# ---------------------------------------------------------------------------
# 分页（api.ts 7.4 节）
# ---------------------------------------------------------------------------

T = TypeVar("T")


class PaginatedResponse(ApiModel, Generic[T]):
    items: list[T] = Field(default_factory=list)
    total: int
    page: int = Field(ge=1)
    page_size: int = Field(ge=1)


# ---------------------------------------------------------------------------
# 系统能力（api.ts 7.4 / 8 节）
# ---------------------------------------------------------------------------


class ParserCapabilitySchema(ApiModel):
    platform: Platform
    source_type: SourceType
    parser: str
    status: ParserStatus


class LlmCapabilitySchema(ApiModel):
    status: LlmStatus
    model: str
    base_url: str


class McpCapabilitySchema(ApiModel):
    enabled: bool
    endpoint_path: str
    auth_required: bool
    tool_count: int


class SystemCapabilitiesSchema(ApiModel):
    parsers: list[ParserCapabilitySchema] = Field(default_factory=list)
    llm: LlmCapabilitySchema
    mcp: McpCapabilitySchema | None = None


# ---------------------------------------------------------------------------
# MCP 连接与配置（GET / PUT / POST /system/mcp-config）
# ---------------------------------------------------------------------------


class McpToolInfoSchema(ApiModel):
    name: str
    title: str
    description: str
    access: Literal["read", "write"]


class McpResourceInfoSchema(ApiModel):
    uri: str
    name: str
    description: str
    mime_type: str


class McpPromptInfoSchema(ApiModel):
    name: str
    description: str


class McpConfigViewSchema(ApiModel):
    enabled: bool
    endpoint_path: str
    protocol_version: str
    has_auth_token: bool
    auth_token_masked: str
    source: Literal["runtime", "env", "default"]
    stdio_command: str
    tools: list[McpToolInfoSchema] = Field(default_factory=list)
    resources: list[McpResourceInfoSchema] = Field(default_factory=list)
    prompts: list[McpPromptInfoSchema] = Field(default_factory=list)


class McpConfigUpdateRequest(ApiModel):
    enabled: bool | None = None
    auth_token: str | None = None
    clear_auth_token: bool = False


class McpTokenRotateResponse(ApiModel):
    auth_token: str
    config: McpConfigViewSchema


class McpConfigTestResultSchema(ApiModel):
    ok: bool
    latency_ms: int
    protocol_version: str
    server_name: str
    server_version: str
    tool_count: int
    resource_count: int
    prompt_count: int
    message: str


# ---------------------------------------------------------------------------
# 运行期 LLM 配置（GET / PUT / POST /system/llm-config）
# ---------------------------------------------------------------------------


class LlmConfigViewSchema(ApiModel):
    """当前生效的 LLM 配置视图（``api_key_masked`` 永不含明文凭据）。"""

    base_url: str
    model: str
    timeout: float
    has_api_key: bool
    api_key_masked: str
    source: Literal["runtime", "env", "unconfigured"]
    status: Literal["connected", "unconfigured"]


class LlmConfigUpdateRequest(ApiModel):
    """PUT /system/llm-config 请求体：留空 ``api_key`` 表示沿用已保存凭据。"""

    base_url: str = ""
    model: str = ""
    timeout: float | None = None
    api_key: str | None = None
    clear_api_key: bool = False


class LlmConfigTestRequest(ApiModel):
    """POST /system/llm-config/test 请求体：非空字段覆盖当前生效配置。"""

    base_url: str | None = None
    api_key: str | None = None
    model: str | None = None
    timeout: float | None = None


class LlmConfigTestResultSchema(ApiModel):
    """连通性探测结果（``message`` 已脱敏，不含凭据）。"""

    ok: bool
    latency_ms: int
    model: str
    base_url: str
    message: str
