/**
 * LogSentinel 前端 API 类型契约
 *
 * 与后端 Schema 的对齐来源：
 * - docs/architecture.md 3.1 节：统一归一化事件模型与领域枚举
 * - docs/architecture.md 4.1 / 4.3 节：YAML 规则、攻击阶段、关系图谱节点与边
 * - docs/architecture.md 6.1 节：alerts / incidents / rules / ingest_batches 表字段
 * - docs/architecture.md 7 节：REST 与 SSE 接口的请求参数与响应载荷
 *
 * 约定：
 * - 时间字段一律为 ISO-8601 UTC 字符串（如 `2026-12-01T02:14:09Z`）；
 * - 后端可空字段显式声明为 `| null`，前端不得用 `undefined` 混用；
 * - 枚举取值使用字符串字面量联合类型，便于与 Pydantic `str, Enum` 无损互转。
 */

/* ------------------------------------------------------------------ */
/* 3.1 领域枚举                                                         */
/* ------------------------------------------------------------------ */

export type Platform = 'linux' | 'android';

export type SourceType = 'auth' | 'syslog' | 'auditd' | 'logcat';

export type ActionType =
  | 'auth_failed'
  | 'auth_success'
  | 'privilege_escalation'
  | 'account_change'
  | 'process_exec'
  | 'service_anomaly'
  | 'file_read'
  | 'file_write'
  | 'device_access'
  | 'permission_use'
  | 'clipboard_read'
  | 'background_data_access'
  | 'system_event';

export type ResourceType =
  | 'host'
  | 'account'
  | 'file'
  | 'device'
  | 'process'
  | 'network'
  | 'permission';

export type OutcomeType = 'success' | 'failure' | 'unknown';

/** 风险域：安全威胁 / 隐私侵犯 / 中性基线，前端据此套用语义双色。 */
export type RiskDomain = 'security' | 'privacy' | 'neutral';

export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';

export type IncidentStatus =
  | 'open'
  | 'investigating'
  | 'confirmed'
  | 'false_positive'
  | 'resolved';

/**
 * 告警处置状态。
 * 架构文档 6.1 节 `alerts.status` 未给出枚举，后端 Phase 3 落地时以此为准；
 * 若后端调整取值，需同步修改本类型。
 */
export type AlertStatus = 'open' | 'acknowledged' | 'resolved';

/**
 * 攻击阶段（YAML 规则 `stage` 字段）。
 * 已确认取值：`initial_access`（初始访问）、`privacy_collection`（隐私采集）；
 * 其余阶段随规则库扩充，保留开放字符串以便新规则无需改动前端即可展示。
 */
export type AttackStage =
  | 'initial_access'
  | 'privilege_escalation'
  | 'execution'
  | 'persistence'
  | 'privacy_collection'
  | 'exfiltration'
  | (string & {});

/** 枚举顺序常量：供筛选器与图例按统一顺序渲染。 */
export const SOURCE_TYPES = ['auth', 'syslog', 'auditd', 'logcat'] as const satisfies readonly SourceType[];
export const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info'] as const satisfies readonly Severity[];
export const INCIDENT_STATUS_ORDER = [
  'open',
  'investigating',
  'confirmed',
  'false_positive',
  'resolved',
] as const satisfies readonly IncidentStatus[];
export const RISK_DOMAINS = ['security', 'privacy', 'neutral'] as const satisfies readonly RiskDomain[];

/* ------------------------------------------------------------------ */
/* 3.1 统一归一化事件                                                   */
/* ------------------------------------------------------------------ */

export interface NormalizedEvent {
  event_id: string;
  batch_id: string;
  /** 日志原始事件时间（UTC） */
  timestamp: string;
  platform: Platform;
  source_type: SourceType;
  /** 主机名或设备标识 */
  host: string;
  /** 触发用户 / UID */
  actor_user: string | null;
  /** 进程名或 Android 包名 */
  actor_process: string | null;
  actor_pid: number | null;
  /** 来源 IP（网络类事件） */
  source_ip: string | null;
  action: ActionType;
  resource_type: ResourceType;
  /** 被操作目标路径 / 对象 */
  resource_target: string | null;
  outcome: OutcomeType;
  risk_domain: RiskDomain;
  /** 解析器给出的级别提示，最终级别以 Alert / Incident 为准 */
  severity_hint: Severity;
  /** 解析出的扩展字段，如 `syscall`、`command`、`tty`、`port`、`foreground` */
  metadata: Record<string, unknown>;
  /** 原始日志文本，支持证据高亮 */
  raw_log: string;
  /** 原始文件行号 */
  line_number: number;
}

/* ------------------------------------------------------------------ */
/* 6.1 批次、规则、告警、事件                                           */
/* ------------------------------------------------------------------ */

export type BatchMode = 'upload' | 'replay' | 'push';

export type BatchStatus = 'pending' | 'running' | 'completed' | 'failed' | 'stopped';

/** 分析批次摘要（`ingest_batches` 表） */
export interface BatchSummary {
  batch_id: string;
  name: string;
  mode: BatchMode;
  platform: Platform;
  status: BatchStatus;
  total_events: number;
  total_alerts: number;
  created_at: string;
  completed_at: string | null;
}

export type RuleType = 'single' | 'threshold' | 'sequence' | 'correlation';

/** 单条规则的匹配条件（YAML `match` 段） */
export interface RuleMatch {
  source_type?: SourceType | SourceType[];
  action?: ActionType | ActionType[];
  outcome?: OutcomeType;
  resource_target_glob?: string[];
  exclude_actor_process?: string[];
}

/** 关联规则的阶段序列（YAML `sequence_rules` 段） */
export interface RuleSequenceStage {
  rule_ids: string[];
}

/** 检测规则（`rules` 表 + YAML 规则文件） */
export interface Rule {
  rule_id: string;
  name: string;
  platform: Platform;
  risk_domain: RiskDomain;
  severity: Severity;
  rule_type: RuleType;
  stage: AttackStage | null;
  enabled: boolean;
  description: string;
  remediation: string[];
  match: RuleMatch;
  /** 时间窗聚合规则 */
  group_by?: string[];
  window_seconds?: number | null;
  threshold?: number | null;
  cooldown_seconds?: number | null;
  /** 跨日志关联规则 */
  link_keys?: string[];
  sequence_rules?: RuleSequenceStage[];
  min_stages_matched?: number | null;
  /** 运行期统计（`GET /api/v1/rules` 附带） */
  hit_count?: number;
  updated_at: string;
}

/** `PATCH /api/v1/rules/{rule_id}` 请求体：在线启停与参数微调 */
export interface RuleUpdatePayload {
  enabled?: boolean;
  severity?: Severity;
  threshold?: number;
  window_seconds?: number;
  cooldown_seconds?: number;
}

/** 告警（`alerts` 表）：单条规则命中或时间窗聚合结果 */
export interface Alert {
  alert_id: string;
  batch_id: string;
  rule_id: string;
  /** 已被关联进 Incident 时非空 */
  incident_id: string | null;
  title: string;
  risk_domain: RiskDomain;
  severity: Severity;
  stage: AttackStage | null;
  status: AlertStatus;
  host: string;
  /** 主体摘要，如 `alice · python3 (4821)` */
  actor_summary: string;
  /** 目标摘要，如 `/home/alice/.ssh/id_rsa` */
  target_summary: string;
  first_seen: string;
  last_seen: string;
  /** 聚合告警覆盖的事件数量 */
  event_count: number;
  /** 规则渲染后的描述、命中上下文与 remediation 等扩展信息 */
  detail: Record<string, unknown>;
}

/** 事件（`incidents` 表）：跨日志关联后的处置单元 */
export interface Incident {
  incident_id: string;
  batch_id: string;
  title: string;
  risk_domain: RiskDomain;
  severity: Severity;
  status: IncidentStatus;
  host: string;
  /** 覆盖的攻击阶段（`stages_json`） */
  stages: AttackStage[];
  summary: string;
  alert_count: number;
  remediation_count?: number;
  rule_ids: string[];
  analysis_source: AnalysisSource | null;
  analysis_markdown: string | null;
  first_seen: string;
  last_seen: string;
  updated_at: string;
}

/** 攻击链时间线节点：一条 Alert 及其在链路中的阶段 */
export interface AttackChainStep {
  alert_id: string;
  rule_id: string;
  stage: AttackStage | null;
  title: string;
  timestamp: string;
  source_type: SourceType;
  risk_domain: RiskDomain;
  severity: Severity;
  host: string;
  actor: string | null;
  target: string | null;
  event_ids: string[];
}

/** 证据行：命中的原始日志及高亮片段 */
export interface EvidenceLine {
  event_id: string;
  alert_id: string | null;
  timestamp: string;
  source_type: SourceType;
  line_number: number;
  raw_log: string;
  /** 需要高亮的子串（IP、路径、命令等） */
  highlights: string[];
}

export type RemediationPriority = 'immediate' | 'high' | 'medium' | 'low';

export interface RemediationStep {
  title: string;
  detail: string;
  command: string | null;
  risk_note: string | null;
}

export interface AgentRemediation {
  remediation_id: string;
  incident_id: string;
  source: string;
  agent_name: string;
  priority: RemediationPriority;
  summary: string;
  steps: RemediationStep[];
  verification_steps: string[];
  proposed_status: IncidentStatus | null;
  created_at: string;
}

/** `GET /api/v1/incidents/{incident_id}` 响应 */
export interface IncidentDetail extends Incident {
  alerts: Alert[];
  /** 按时间升序排列的跨日志攻击链 */
  timeline: AttackChainStep[];
  evidence: EvidenceLine[];
  remediations?: AgentRemediation[];
}

/* ------------------------------------------------------------------ */
/* 4.3 主体-资源关系图谱（ECharts Graph 载荷）                           */
/* ------------------------------------------------------------------ */

export type GraphNodeCategory = 'ip' | 'user' | 'process' | 'file' | 'device';

export interface GraphNode {
  id: string;
  name: string;
  category: GraphNodeCategory;
  /** 关联事件数，用于节点大小映射 */
  value: number;
  risk_domain: RiskDomain;
  /** 点击节点后用于联动高亮的原始事件 */
  event_ids: string[];
}

export interface GraphLink {
  source: string;
  target: string;
  /** 关系语义，如 `SSH 爆破`、`sudo 提权`、`越权读取` */
  label: string;
  value: number;
  risk_domain: RiskDomain;
  alert_ids: string[];
}

export interface GraphCategory {
  name: GraphNodeCategory;
  label: string;
}

/** `GET /api/v1/incidents/{incident_id}/graph` 响应 */
export interface IncidentGraph {
  incident_id: string;
  nodes: GraphNode[];
  links: GraphLink[];
  categories: GraphCategory[];
}

/* ------------------------------------------------------------------ */
/* 7.1 仪表盘与统计                                                     */
/* ------------------------------------------------------------------ */

export interface TimelinePoint {
  /** 时间桶起点（UTC） */
  timestamp: string;
  security: number;
  privacy: number;
}

export interface TopSourceIp {
  source_ip: string;
  count: number;
  risk_domain: RiskDomain;
  last_seen: string;
}

export interface TopSensitiveResource {
  resource_target: string;
  resource_type: ResourceType;
  risk_domain: RiskDomain;
  count: number;
}

export interface SourceShare {
  source_type: SourceType;
  count: number;
  /** 0–1 的占比 */
  ratio: number;
}

/** `GET /api/v1/dashboard/overview?batch_id=` 响应 */
export interface DashboardOverview {
  /** 为空表示统计全部批次 */
  batch_id: string | null;
  /** 综合安全评分 0–100，越高越安全 */
  security_score: number;
  total_events: number;
  security_alerts: number;
  privacy_alerts: number;
  /** 高危事件数（severity 为 high / critical 的 Incident） */
  high_severity_incidents: number;
  timeline: TimelinePoint[];
  top_source_ips: TopSourceIp[];
  top_sensitive_resources: TopSensitiveResource[];
  source_distribution: SourceShare[];
  generated_at: string;
}

/* ------------------------------------------------------------------ */
/* 7.2 日志接入、回放与上报                                             */
/* ------------------------------------------------------------------ */

export interface ScenarioFile {
  source_type: SourceType;
  filename: string;
  lines: number;
}

/**
 * 内置仿真剧本清单（`GET /api/v1/replay/scenarios`）。
 * 字段需与 `datasets/scenarios/<scenario_id>/manifest.json`（Task B 产出）保持一致。
 */
export interface ScenarioLineCounts {
  'auth.log': number;
  syslog: number;
  'audit.log': number;
  total: number;
  [filename: string]: number;
}

export interface ScenarioManifest {
  scenario_id: string;
  title: string;
  description: string;
  /** 预期触发的规则 ID 列表；正常基线剧本为空数组 */
  expected_alerts: string[];
  /** 预期关联出的 Incident 数量；正常基线剧本为 0 */
  expected_incidents: number;
  /** 各日志源及总行数统计 */
  line_counts: ScenarioLineCounts;
  /** 可选扩展字段（由后端 API 补充） */
  platform?: Platform;
  is_baseline?: boolean;
}

/** 回放倍速：`0` 表示极速全量导入 */
export type ReplaySpeed = 1 | 5 | 20 | 0;

export interface ReplayStartRequest {
  scenario_id: string;
  speed: ReplaySpeed;
}

export type ReplayStatus = 'running' | 'paused' | 'stopped' | 'completed' | 'failed';

export interface ReplaySession {
  session_id: string;
  batch_id: string;
  scenario_id: string;
  speed: ReplaySpeed;
  status: ReplayStatus;
  total_lines: number;
  processed_lines: number;
  started_at: string;
  updated_at: string;
}

export type DuplicateAction = 'new' | 'append';

export interface DuplicateCheckResult {
  duplicate: boolean;
  existing_batch: BatchSummary | null;
  matched_files: string[];
}

export interface ClearBatchesResult {
  cleared: boolean;
  deleted_count: number;
}

export interface IngestFileResult {
  filename: string;
  /** `auto` 检测或显式指定的来源类型 */
  source_type: SourceType;
  lines: number;
  /** 成功解析为 NormalizedEvent 的行数 */
  parsed: number;
  /** 畸形或无法归类而被跳过的行数 */
  skipped: number;
}

/** `POST /api/v1/ingest/upload` 响应：同步完成解析、检测与关联 */
export interface IngestUploadResult {
  appended?: boolean;
  batch_id: string;
  files: IngestFileResult[];
  total_events: number;
  total_alerts: number;
  total_incidents: number;
  started_at: string;
  completed_at: string;
}

/** `POST /api/v1/ingest/push` 请求体：外部采集脚本或二期 Android 推送端 */
export interface IngestPushRequest {
  duplicate_action?: DuplicateAction;
  target_batch_id?: string | null;
  platform: Platform;
  source_type: SourceType;
  host: string;
  lines: string[];
}

/* ------------------------------------------------------------------ */
/* 7.2 / 5 SSE 实时事件流                                               */
/* ------------------------------------------------------------------ */

export type SSEEventType =
  | 'replay_progress'
  | 'alert_created'
  | 'incident_updated'
  | 'replay_completed';

export interface ReplayProgress {
  session_id: string;
  batch_id: string;
  processed_lines: number;
  total_lines: number;
  total_events: number;
  total_alerts: number;
}

export interface ReplayCompleted {
  session_id: string;
  batch_id: string;
  total_events: number;
  total_alerts: number;
  total_incidents: number;
  completed_at: string;
}

/** `GET /api/v1/stream/events` 推送的载荷，按 `event` 字段判别 */
export type SSEEvent =
  | { event: 'replay_progress'; data: ReplayProgress }
  | { event: 'alert_created'; data: Alert }
  | { event: 'incident_updated'; data: Incident }
  | { event: 'replay_completed'; data: ReplayCompleted };

/* ------------------------------------------------------------------ */
/* 7.3 事件、攻击链、图谱与研判                                         */
/* ------------------------------------------------------------------ */

export interface IncidentQuery {
  batch_id?: string;
  risk_domain?: RiskDomain;
  severity?: Severity;
  status?: IncidentStatus;
  page?: number;
  page_size?: number;
}

export interface AlertQuery {
  batch_id?: string;
  incident_id?: string;
  rule_id?: string;
  risk_domain?: RiskDomain;
  severity?: Severity;
  page?: number;
  page_size?: number;
}

/** `PATCH /api/v1/incidents/{incident_id}/status` 请求体 */
export interface IncidentStatusUpdate {
  status: IncidentStatus;
  note?: string;
}

/** 研判来源：OpenAI 兼容接口，或无 Key / 不可达 / 超时后的模板降级 */
export type AnalysisSource = 'openai_compatible' | 'template_fallback';

/** `POST /api/v1/incidents/{incident_id}/analyze` 响应 */
export interface IncidentAnalysis {
  incident_id: string;
  analysis_source: AnalysisSource;
  /** 四段结构化 Markdown：定性定级 / 链路复盘 / 影响评估 / 处置建议 */
  markdown: string;
  model: string | null;
  /** 发生降级时的原因说明 */
  degraded_reason: string | null;
  generated_at: string;
}

/* ------------------------------------------------------------------ */
/* 7.4 日志检索、规则管理与报告导出                                     */
/* ------------------------------------------------------------------ */

export interface LogQuery {
  batch_id?: string;
  source_type?: SourceType;
  risk_domain?: RiskDomain;
  action?: ActionType;
  /** 原始日志与归一化字段的全文关键字 */
  q?: string;
  page: number;
  page_size: number;
}

export interface Paginated<T> {
  items: T[];
  total: number;
  page: number;
  page_size: number;
}

export type LogPage = Paginated<NormalizedEvent>;
export type IncidentPage = Paginated<Incident>;
export type AlertPage = Paginated<Alert>;

export type ReportFormat = 'markdown' | 'html';

export interface ReportExportQuery {
  format: ReportFormat;
  batch_id?: string;
  incident_id?: string;
}

/* ------------------------------------------------------------------ */
/* 7.4 / 8 系统能力与健康检查                                           */
/* ------------------------------------------------------------------ */

export type ParserStatus = 'ready' | 'contract_reserved';

export interface ParserCapability {
  platform: Platform;
  source_type: SourceType;
  /** 解析器类名，如 `AuthLogParser` */
  parser: string;
  status: ParserStatus;
}

export type LlmStatus = 'connected' | 'degraded' | 'unconfigured';

/** LLM 联调状态（脱敏，不含 API Key） */
export interface LlmCapability {
  status: LlmStatus;
  model: string;
  base_url: string;
}

export type LlmConfigSource = 'runtime' | 'env' | 'unconfigured';

/** `GET / PUT /api/v1/system/llm-config` 响应（API Key 仅脱敏展示） */
export interface LlmConfigView {
  base_url: string;
  model: string;
  timeout: number;
  has_api_key: boolean;
  api_key_masked: string;
  source: LlmConfigSource;
  status: 'connected' | 'unconfigured';
}

/** `PUT /api/v1/system/llm-config` 请求体 */
export interface LlmConfigUpdatePayload {
  base_url: string;
  model: string;
  timeout: number;
  api_key?: string | null;
  clear_api_key?: boolean;
}

/** `POST /api/v1/system/llm-config/test` 请求体 */
export interface LlmConfigTestPayload {
  base_url?: string | null;
  api_key?: string | null;
  model?: string | null;
  timeout?: number | null;
}

/** `POST /api/v1/system/llm-config/test` 响应 */
export interface LlmConfigTestResult {
  ok: boolean;
  latency_ms: number;
  model: string;
  base_url: string;
  message: string;
}

export interface McpCapability {
  enabled: boolean;
  endpoint_path: string;
  auth_required: boolean;
  tool_count: number;
}

export interface McpToolInfo {
  name: string;
  title: string;
  description: string;
  access: 'read' | 'write';
}

export interface McpResourceInfo {
  uri: string;
  name: string;
  description: string;
  mime_type: string;
}

export interface McpPromptInfo {
  name: string;
  description: string;
}

export interface McpConfigView {
  enabled: boolean;
  endpoint_path: string;
  protocol_version: string;
  has_auth_token: boolean;
  auth_token_masked: string;
  source: 'runtime' | 'env' | 'default';
  stdio_command: string;
  tools: McpToolInfo[];
  resources: McpResourceInfo[];
  prompts: McpPromptInfo[];
}

export interface McpConfigUpdatePayload {
  enabled?: boolean;
  auth_token?: string | null;
  clear_auth_token?: boolean;
}

export interface McpTokenRotateResult {
  auth_token: string;
  config: McpConfigView;
}

export interface McpConfigTestResult {
  ok: boolean;
  latency_ms: number;
  protocol_version: string;
  server_name: string;
  server_version: string;
  tool_count: number;
  resource_count: number;
  prompt_count: number;
  message: string;
}

/** `GET /api/v1/system/capabilities` 响应 */
export interface SystemCapabilities {
  parsers: ParserCapability[];
  llm: LlmCapability;
  mcp?: McpCapability;
}

/** `GET /api/v1/health` 响应 */
export interface HealthResponse {
  status: 'ok';
  app: string;
  database: 'sqlite_wal';
}

/** FastAPI `HTTPException` 错误体 */
export interface ApiError {
  detail: string;
}
