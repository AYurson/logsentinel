/**
 * LogSentinel 前端 API 客户端（docs/plan-phase4.md 第 1 节共享契约）
 *
 * - 全部请求统一挂 `/api/v1` 前缀：开发态由 Vite 反向代理到 FastAPI，
 *   单端口演示（FastAPI 静态托管）下同样是相对路径，无需改动；
 * - 失败一律抛出 {@link ApiRequestError}，`detail` 取自 FastAPI `HTTPException` 错误体，
 *   供页面直接展示给用户（不吞错、不伪造兜底数据）；
 * - 类型全部来自 `../types/api`，与后端 Pydantic Schema 一一对应。
 */

import type {
  Alert,
  AlertPage,
  AlertQuery,
  BatchSummary,
  ClearBatchesResult,
  DuplicateAction,
  DuplicateCheckResult,
  DashboardOverview,
  Incident,
  IncidentAnalysis,
  IncidentDetail,
  IncidentGraph,
  IncidentPage,
  IncidentQuery,
  IncidentStatusUpdate,
  IngestPushRequest,
  IngestUploadResult,
  LlmConfigTestPayload,
  LlmConfigTestResult,
  LlmConfigUpdatePayload,
  LlmConfigView,
  LogPage,
  LogQuery,
  McpConfigTestResult,
  McpConfigUpdatePayload,
  McpConfigView,
  McpTokenRotateResult,
  Platform,
  ReplayCompleted,
  ReplayProgress,
  ReplaySession,
  ReplayStartRequest,
  ReportExportQuery,
  Rule,
  RuleUpdatePayload,
  ScenarioManifest,
  SSEEvent,
  SSEEventType,
  SystemCapabilities,
} from '../types/api';

/** 统一接口前缀（REST 与 SSE 共用）。 */
export const API_PREFIX = '/api/v1';

/** SSE 命名事件清单（与后端 `SSEEventBus.format_sse` 输出一致）。 */
const SSE_EVENT_TYPES: readonly SSEEventType[] = [
  'replay_progress',
  'alert_created',
  'incident_updated',
  'replay_completed',
];

/* ------------------------------------------------------------------ */
/* 错误模型                                                             */
/* ------------------------------------------------------------------ */

/** 后端返回的非 2xx 响应（`status=0` 表示网络层不可达）。 */
export class ApiRequestError extends Error {
  readonly status: number;
  readonly detail: string;

  constructor(status: number, detail: string) {
    super(detail);
    this.name = 'ApiRequestError';
    this.status = status;
    this.detail = detail;
    Object.setPrototypeOf(this, ApiRequestError.prototype);
  }
}

/* ------------------------------------------------------------------ */
/* 内部工具                                                             */
/* ------------------------------------------------------------------ */

type QueryValue = string | number | boolean | null | undefined;

/** 把可空查询参数序列化为 `?a=1&b=2`，空值直接丢弃（后端按缺省处理）。 */
function toQueryString(params?: Record<string, QueryValue>): string {
  if (!params) return '';
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === '') continue;
    search.append(key, String(value));
  }
  const query = search.toString();
  return query ? `?${query}` : '';
}

/** FastAPI 错误体可能是字符串、校验错误数组或对象，统一压成一行可读文案。 */
function stringifyDetail(detail: unknown, fallback: string): string {
  if (typeof detail === 'string' && detail.trim()) return detail;
  if (Array.isArray(detail)) {
    const messages = detail.map((item) => {
      if (item && typeof item === 'object') {
        const record = item as { msg?: unknown; loc?: unknown };
        const message = typeof record.msg === 'string' ? record.msg : JSON.stringify(item);
        const location = Array.isArray(record.loc) ? record.loc.join('.') : '';
        return location ? `${location}: ${message}` : message;
      }
      return String(item);
    });
    if (messages.length > 0) return messages.join('；');
  }
  if (detail && typeof detail === 'object') return JSON.stringify(detail);
  return fallback;
}

async function toApiError(response: Response): Promise<ApiRequestError> {
  const fallback = `HTTP ${response.status}${response.statusText ? ` ${response.statusText}` : ''}`;
  let detail = fallback;
  try {
    const text = await response.text();
    if (text) {
      try {
        const body = JSON.parse(text) as { detail?: unknown; message?: unknown };
        detail = stringifyDetail(body.detail ?? body.message ?? body, fallback);
      } catch {
        detail = text.slice(0, 300);
      }
    }
  } catch {
    // 读取错误体失败时退回状态码文案
  }
  return new ApiRequestError(response.status, detail);
}

interface RequestOptions {
  method?: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  query?: Record<string, QueryValue>;
  /** JSON 请求体（与 `formData` 互斥） */
  json?: unknown;
  /** multipart 请求体：绝不手动设置 Content-Type，交给浏览器带 boundary */
  formData?: FormData;
  signal?: AbortSignal;
}

async function request<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const { method = 'GET', query, json, formData, signal } = options;

  const headers: Record<string, string> = { Accept: 'application/json' };
  let body: BodyInit | undefined;
  if (formData) {
    body = formData;
  } else if (json !== undefined) {
    headers['Content-Type'] = 'application/json';
    body = JSON.stringify(json);
  }

  let response: Response;
  try {
    response = await fetch(`${API_PREFIX}${path}${toQueryString(query)}`, {
      method,
      headers,
      body,
      signal,
      cache: 'no-store',
    });
  } catch (error) {
    if (signal?.aborted || (error instanceof Error && error.name === 'AbortError')) throw error;
    throw new ApiRequestError(0, `无法连接后端服务（${API_PREFIX}${path}），请确认 FastAPI 已启动`);
  }

  if (!response.ok) {
    throw await toApiError(response);
  }
  if (response.status === 204) {
    return undefined as T;
  }

  const text = await response.text();
  if (!text.trim()) {
    return undefined as T;
  }
  try {
    return JSON.parse(text) as T;
  } catch {
    throw new ApiRequestError(response.status, `响应不是合法 JSON（${API_PREFIX}${path}）`);
  }
}

/* ------------------------------------------------------------------ */
/* 7.4 / 8 系统健康与能力                                               */
/* ------------------------------------------------------------------ */

export function getCapabilities(): Promise<SystemCapabilities> {
  return request<SystemCapabilities>('/system/capabilities');
}

export function getLlmConfig(): Promise<LlmConfigView> {
  return request<LlmConfigView>('/system/llm-config');
}

export function updateLlmConfig(payload: LlmConfigUpdatePayload): Promise<LlmConfigView> {
  return request<LlmConfigView>('/system/llm-config', { method: 'PUT', json: payload });
}

export function testLlmConfig(
  payload: LlmConfigTestPayload,
  signal?: AbortSignal,
): Promise<LlmConfigTestResult> {
  return request<LlmConfigTestResult>('/system/llm-config/test', {
    method: 'POST',
    json: payload,
    signal,
  });
}

/* ------------------------------------------------------------------ */
/* 7.1 仪表盘                                                           */
/* ------------------------------------------------------------------ */

/** `batchId` 为空表示统计全部批次。 */
export function getDashboardOverview(batchId?: string | null): Promise<DashboardOverview> {
  return request<DashboardOverview>('/dashboard/overview', { query: { batch_id: batchId } });
}

/* ------------------------------------------------------------------ */
/* 7.2 日志接入、批次与回放                                             */
/* ------------------------------------------------------------------ */

export function listBatches(): Promise<BatchSummary[]> {
  return request<BatchSummary[]>('/batches');
}

/** `DELETE /api/v1/batches/{batch_id}` 响应体（契约类型未收录，在此就地声明）。 */
export interface DeleteBatchResult {
  deleted: boolean;
  batch_id: string;
}

export function deleteBatch(batchId: string): Promise<DeleteBatchResult> {
  return request<DeleteBatchResult>(`/batches/${encodeURIComponent(batchId)}`, { method: 'DELETE' });
}

export function clearAllBatches(): Promise<ClearBatchesResult> {
  return request('/batches', { method: 'DELETE' });
}

function uploadForm(files: File[], sourceType = 'auto') {
  const form = new FormData();
  for (const file of files) form.append('files', file, file.name);
  form.append('source_type', sourceType);
  return form;
}

export function checkUploadDuplicate(files: File[], sourceType = 'auto'): Promise<DuplicateCheckResult> {
  return request('/ingest/upload/check', { method: 'POST', formData: uploadForm(files, sourceType) });
}

export function checkPushDuplicate(payload: IngestPushRequest): Promise<DuplicateCheckResult> {
  return request('/ingest/push/check', { method: 'POST', json: payload });
}

interface DuplicateOptions {
  duplicateAction?: DuplicateAction;
  targetBatchId?: string;
}

export interface UploadLogsOptions extends DuplicateOptions {
  /** `auto`（默认）按内容置信度 + 文件名识别，也可显式指定 auth / syslog / auditd / logcat */
  sourceType?: string;
  batchName?: string;
  platform?: Platform;
}

/**
 * 同步上传多份日志并完成「解析 → 检测 → 关联」。
 * 使用 FormData 多文件字段 `files`；不手动设置 Content-Type，浏览器会自动带 boundary。
 */
export function uploadLogs(
  files: File[],
  options: UploadLogsOptions = {},
): Promise<IngestUploadResult> {
  const form = uploadForm(files, options.sourceType);
  if (options.duplicateAction) form.append('duplicate_action', options.duplicateAction);
  if (options.targetBatchId) form.append('target_batch_id', options.targetBatchId);
  if (options.batchName) {
    form.append('batch_name', options.batchName);
  }
  form.append('platform', options.platform ?? 'linux');
  return request<IngestUploadResult>('/ingest/upload', { method: 'POST', formData: form });
}

export function pushLogs(
  payload: IngestPushRequest,
  options: DuplicateOptions = {},
): Promise<IngestUploadResult> {
  return request('/ingest/push', {
    method: 'POST',
    json: {
      ...payload,
      duplicate_action: options.duplicateAction ?? payload.duplicate_action,
      target_batch_id: options.targetBatchId ?? payload.target_batch_id,
    },
  });
}

export function listScenarios(): Promise<ScenarioManifest[]> {
  return request<ScenarioManifest[]>('/replay/scenarios');
}

export function startReplay(payload: ReplayStartRequest): Promise<ReplaySession> {
  return request<ReplaySession>('/replay/start', { method: 'POST', json: payload });
}

export function pauseReplay(sessionId: string): Promise<ReplaySession> {
  return request<ReplaySession>(`/replay/${encodeURIComponent(sessionId)}/pause`, { method: 'POST' });
}

export function resumeReplay(sessionId: string): Promise<ReplaySession> {
  return request<ReplaySession>(`/replay/${encodeURIComponent(sessionId)}/resume`, { method: 'POST' });
}

export function stopReplay(sessionId: string): Promise<ReplaySession> {
  return request<ReplaySession>(`/replay/${encodeURIComponent(sessionId)}/stop`, { method: 'POST' });
}

/* ------------------------------------------------------------------ */
/* 7.3 告警、事件、图谱与研判                                           */
/* ------------------------------------------------------------------ */

export function listIncidents(query: IncidentQuery = {}): Promise<IncidentPage> {
  return request<IncidentPage>('/incidents', {
    query: {
      batch_id: query.batch_id,
      risk_domain: query.risk_domain,
      severity: query.severity,
      status: query.status,
      page: query.page,
      page_size: query.page_size,
    },
  });
}

export function getIncidentDetail(incidentId: string): Promise<IncidentDetail> {
  return request<IncidentDetail>(`/incidents/${encodeURIComponent(incidentId)}`);
}

export function getIncidentGraph(incidentId: string): Promise<IncidentGraph> {
  return request<IncidentGraph>(`/incidents/${encodeURIComponent(incidentId)}/graph`);
}

export function updateIncidentStatus(
  incidentId: string,
  payload: IncidentStatusUpdate,
): Promise<Incident> {
  return request<Incident>(`/incidents/${encodeURIComponent(incidentId)}/status`, {
    method: 'PATCH',
    json: payload,
  });
}

/** LLM 优先、失败自动降级为离线模板的研判生成（不设短超时，跟随服务端流式读取与超时上限）。 */
export function analyzeIncident(
  incidentId: string,
  signal?: AbortSignal,
): Promise<IncidentAnalysis> {
  return request<IncidentAnalysis>(`/incidents/${encodeURIComponent(incidentId)}/analyze`, {
    method: 'POST',
    signal,
  });
}

export function listAlerts(query: AlertQuery = {}): Promise<AlertPage> {
  return request<AlertPage>('/alerts', {
    query: {
      batch_id: query.batch_id,
      incident_id: query.incident_id,
      rule_id: query.rule_id,
      risk_domain: query.risk_domain,
      severity: query.severity,
      page: query.page,
      page_size: query.page_size,
    },
  });
}

/* ------------------------------------------------------------------ */
/* 7.4 日志检索、规则管理与报告导出                                     */
/* ------------------------------------------------------------------ */

export function searchLogs(query: LogQuery): Promise<LogPage> {
  return request<LogPage>('/logs', {
    query: {
      batch_id: query.batch_id,
      source_type: query.source_type,
      risk_domain: query.risk_domain,
      action: query.action,
      q: query.q,
      page: query.page,
      page_size: query.page_size,
    },
  });
}

export function listRules(): Promise<Rule[]> {
  return request<Rule[]>('/rules');
}

export function updateRule(ruleId: string, payload: RuleUpdatePayload): Promise<Rule> {
  return request<Rule>(`/rules/${encodeURIComponent(ruleId)}`, { method: 'PATCH', json: payload });
}

/** 报告导出是浏览器直连的附件下载，只需拼出带查询串的相对地址。 */
export function getReportExportUrl(query: ReportExportQuery): string {
  return `${API_PREFIX}/reports/export${toQueryString({
    format: query.format,
    batch_id: query.batch_id,
    incident_id: query.incident_id,
  })}`;
}

export function getMcpConfig(signal?: AbortSignal): Promise<McpConfigView> {
  return request<McpConfigView>('/system/mcp-config', { signal });
}

export function updateMcpConfig(payload: McpConfigUpdatePayload): Promise<McpConfigView> {
  return request<McpConfigView>('/system/mcp-config', { method: 'PUT', json: payload });
}

export function rotateMcpToken(): Promise<McpTokenRotateResult> {
  return request<McpTokenRotateResult>('/system/mcp-config/rotate-token', { method: 'POST' });
}

export function testMcpConnection(): Promise<McpConfigTestResult> {
  return request<McpConfigTestResult>('/system/mcp-config/test', { method: 'POST' });
}

/* ------------------------------------------------------------------ */
/* 5 SSE 实时事件流                                                     */
/* ------------------------------------------------------------------ */

export interface SSEHandlers {
  onOpen?: () => void;
  onError?: () => void;
  onEvent: (event: SSEEvent) => void;
}

/**
 * 订阅 `/api/v1/stream/events`，显式监听四个命名事件并解析 JSON 后回调 `onEvent`。
 * 返回清理函数：关闭连接并摘除监听，避免热更新 / 卸载后回调打到已销毁的组件。
 */
export function subscribeSSE(handlers: SSEHandlers): () => void {
  if (typeof EventSource === 'undefined') {
    handlers.onError?.();
    return () => undefined;
  }

  const source = new EventSource(`${API_PREFIX}/stream/events`);
  let closed = false;

  source.onopen = () => {
    if (!closed) handlers.onOpen?.();
  };
  source.onerror = () => {
    if (!closed) handlers.onError?.();
  };

  const dispatch = (type: SSEEventType, raw: string) => {
    let data: unknown;
    try {
      data = JSON.parse(raw);
    } catch {
      return; // 畸形帧直接丢弃，不让单条脏数据打断整条流
    }
    switch (type) {
      case 'replay_progress':
        handlers.onEvent({ event: 'replay_progress', data: data as ReplayProgress });
        break;
      case 'alert_created':
        handlers.onEvent({ event: 'alert_created', data: data as Alert });
        break;
      case 'incident_updated':
        handlers.onEvent({ event: 'incident_updated', data: data as Incident });
        break;
      case 'replay_completed':
        handlers.onEvent({ event: 'replay_completed', data: data as ReplayCompleted });
        break;
    }
  };

  const listeners = SSE_EVENT_TYPES.map((type) => {
    const listener = (message: Event) => {
      if (closed) return;
      const raw = (message as MessageEvent<string>).data;
      if (typeof raw === 'string') dispatch(type, raw);
    };
    source.addEventListener(type, listener);
    return { type, listener };
  });

  return () => {
    if (closed) return;
    closed = true;
    for (const { type, listener } of listeners) {
      source.removeEventListener(type, listener);
    }
    source.onopen = null;
    source.onerror = null;
    source.close();
  };
}
