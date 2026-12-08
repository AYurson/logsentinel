/**
 * 日志检索页（路由 `/logs`）
 *
 * - 顶部紧凑多条件检索栏：全文关键字（回车立即查 + 300ms 防抖）、日志源、风险域、动作动词；
 *   支持 URL `?q=` 与 `?source_type=` 预填（大屏 Top IP 一键跳转），并把当前条件回写地址栏便于分享。
 * - 高密度事件表格：UTC 时间 / 来源 / 主机 / 主体 / 动作 / 目标资源 / 结果 / 风险域；
 *   点击任意行手风琴展开「原始日志 + metadata」证据面板。
 * - 数据一律来自 `GET /api/v1/logs`（searchLogs），随 selectedBatchId 与 dataVersion 联动刷新。
 */

import { Fragment, useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import {
  AlertTriangle,
  ArrowRight,
  Check,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  Copy,
  Inbox,
  RefreshCw,
  RotateCcw,
  Search,
  X,
} from 'lucide-react';
import { ApiRequestError, searchLogs } from '../api/client';
import { RiskDomainBadge, SourceTypeBadge } from '../components/soc/Badges';
import { useSoc } from '../context/SocContext';
import type {
  ActionType,
  LogQuery,
  NormalizedEvent,
  OutcomeType,
  RiskDomain,
  SourceType,
} from '../types/api';
import { RISK_DOMAINS, SOURCE_TYPES } from '../types/api';

/* ------------------------------------------------------------------ */
/* 常量与文案                                                           */
/* ------------------------------------------------------------------ */

/** 页大小档位：20 / 50 / 100，默认 50 兼顾首屏密度与单次往返体积。 */
const PAGE_SIZES = [20, 50, 100] as const;
const DEFAULT_PAGE_SIZE = 50;

/** 关键字防抖：输入停顿 300ms 后自动提交检索，回车可跳过等待。 */
const KEYWORD_DEBOUNCE_MS = 300;

/** SSE 推送触发的重取节流：回放期间告警高频到达，500ms 内最多重取一次。 */
const REFRESH_THROTTLE_MS = 500;

/** 动作动词筛选项（与 docs/architecture.md 3.1 节 ActionType 对齐）。 */
const ACTION_FILTERS: { value: ActionType; label: string }[] = [
  { value: 'auth_failed', label: '认证失败' },
  { value: 'auth_success', label: '认证成功' },
  { value: 'privilege_escalation', label: '权限提升' },
  { value: 'process_exec', label: '进程执行' },
  { value: 'file_read', label: '文件读取' },
  { value: 'device_access', label: '设备访问' },
  { value: 'permission_use', label: '权限调用' },
  { value: 'system_event', label: '系统事件' },
];

/** 动作中文说明：表格只显示等宽英文原值，中文放在 title 里。 */
const ACTION_LABELS: Record<string, string> = {
  auth_failed: '认证失败',
  auth_success: '认证成功',
  privilege_escalation: '权限提升',
  account_change: '账号变更',
  process_exec: '进程执行',
  service_anomaly: '服务异常',
  file_read: '文件读取',
  file_write: '文件写入',
  device_access: '设备访问',
  permission_use: '权限调用',
  clipboard_read: '剪贴板读取',
  background_data_access: '后台数据访问',
  system_event: '系统事件',
};

const RISK_DOMAIN_FILTER_LABELS: Record<RiskDomain, string> = {
  security: '安全威胁',
  privacy: '隐私侵犯',
  neutral: '正常基线',
};

/** 结果语义色点：success 绿 / failure 红 / unknown 灰，文字保留原值避免只靠颜色传达。 */
const OUTCOME_META: Record<OutcomeType, { dot: string; text: string }> = {
  success: { dot: 'bg-baseline', text: 'text-ink-muted' },
  failure: { dot: 'bg-security-critical', text: 'text-rose-300' },
  unknown: { dot: 'bg-ink-faint', text: 'text-ink-faint' },
};

/** metadata 展示顺序：审计字段优先，其余按字母序，保证同一条日志的键位置稳定。 */
const METADATA_PRIORITY = [
  'syscall',
  'tty',
  'proctitle',
  'command',
  'background',
  'exe',
  'cwd',
  'uid',
  'auid',
  'ses',
  'port',
  'foreground',
];

const COLUMN_COUNT = 9;

/* ------------------------------------------------------------------ */
/* 工具函数                                                             */
/* ------------------------------------------------------------------ */

function cx(...parts: (string | false | null | undefined)[]): string {
  return parts.filter((part): part is string => typeof part === 'string' && part.length > 0).join(' ');
}

function formatCount(value: number): string {
  return Number.isFinite(value) ? Math.round(value).toLocaleString('en-US') : '0';
}

/** UTC 时间：等宽展示到秒，完整 ISO 值放在 title 里。 */
function formatUtc(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toISOString().replace('T', ' ').replace(/\.\d+Z$/, '');
}

function normalizeSourceType(value: string | null): SourceType | '' {
  return value && (SOURCE_TYPES as readonly string[]).includes(value) ? (value as SourceType) : '';
}

function describeError(cause: unknown): string {
  if (cause instanceof ApiRequestError) return cause.detail;
  if (cause instanceof Error && cause.message) return cause.message;
  return '请求失败，请确认后端服务已启动';
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function actorSummary(event: NormalizedEvent): string {
  const parts: string[] = [];
  if (event.actor_user) parts.push(event.actor_user);
  if (event.actor_process) {
    parts.push(event.actor_pid != null ? `${event.actor_process}[${event.actor_pid}]` : event.actor_process);
  }
  return parts.length > 0 ? parts.join(' · ') : '—';
}

function orderMetadata(metadata: Record<string, unknown>): [string, unknown][] {
  const entries = Object.entries(metadata ?? {});
  const rank = (key: string) => {
    const index = METADATA_PRIORITY.indexOf(key);
    return index === -1 ? METADATA_PRIORITY.length : index;
  };
  return entries.sort(([a], [b]) => {
    const diff = rank(a) - rank(b);
    return diff !== 0 ? diff : a.localeCompare(b, 'en');
  });
}

function formatMetadataValue(value: unknown): { text: string; tone: string } {
  if (value === null) return { text: 'null', tone: 'text-ink-faint' };
  if (typeof value === 'boolean') {
    return { text: value ? 'true' : 'false', tone: value ? 'text-ink' : 'text-ink-faint' };
  }
  if (typeof value === 'number') return { text: String(value), tone: 'text-ink' };
  if (typeof value === 'string') return { text: value === '' ? '""' : value, tone: 'text-ink' };
  try {
    return { text: JSON.stringify(value), tone: 'text-ink-muted' };
  } catch {
    return { text: String(value), tone: 'text-ink-muted' };
  }
}

/** 页码窗口：始终保留首尾页与当前页邻域，中间用省略号收拢。 */
function buildPageList(current: number, totalPages: number): (number | 'gap')[] {
  if (totalPages <= 7) {
    return Array.from({ length: totalPages }, (_, index) => index + 1);
  }
  const wanted = [1, totalPages, current - 1, current, current + 1].filter(
    (page) => page >= 1 && page <= totalPages,
  );
  const sorted = Array.from(new Set(wanted)).sort((a, b) => a - b);
  const result: (number | 'gap')[] = [];
  let previous = 0;
  for (const page of sorted) {
    if (previous && page - previous > 1) result.push('gap');
    result.push(page);
    previous = page;
  }
  return result;
}

/* ------------------------------------------------------------------ */
/* 局部组件                                                             */
/* ------------------------------------------------------------------ */

/** 关键字命中高亮：仅在已提交检索词非空时生效，避免无意义的标记噪声。 */
function HighlightedText({ text, keyword }: { text: string; keyword: string }) {
  const needle = keyword.trim();
  if (!needle) return <>{text}</>;
  const parts = text.split(new RegExp(`(${escapeRegExp(needle)})`, 'gi'));
  return (
    <>
      {parts.map((part, index) =>
        part.toLowerCase() === needle.toLowerCase() ? (
          <mark key={index} className="rounded-sm bg-info/20 text-ink">
            {part}
          </mark>
        ) : (
          <span key={index}>{part}</span>
        ),
      )}
    </>
  );
}

function CopyButton({ text, label }: { text: string; label: string }) {
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!copied) return;
    const timer = window.setTimeout(() => setCopied(false), 1600);
    return () => window.clearTimeout(timer);
  }, [copied]);

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
    } catch {
      setCopied(false);
    }
  };

  return (
    <button type="button" onClick={() => void copy()} className="btn px-2 py-1" aria-label={label}>
      {copied ? (
        <Check className="h-3 w-3 text-baseline" aria-hidden="true" />
      ) : (
        <Copy className="h-3 w-3" aria-hidden="true" />
      )}
      {copied ? '已复制' : '复制'}
    </button>
  );
}

interface SelectOption {
  value: string;
  label: string;
}

/** 带前置标签的原生下拉：紧凑、可键盘操作，选项文案为「英文原值 · 中文」。 */
function FilterSelect({
  label,
  value,
  options,
  onChange,
}: {
  label: string;
  value: string;
  options: SelectOption[];
  onChange: (value: string) => void;
}) {
  const id = useId();
  return (
    <div className="flex items-center gap-1.5">
      <label htmlFor={id} className="whitespace-nowrap text-[11px] text-ink-faint">
        {label}
      </label>
      <div className="relative">
        <select
          id={id}
          value={value}
          onChange={(event) => onChange(event.target.value)}
          className="field w-auto appearance-none py-1 pl-2.5 pr-7 text-[12px]"
        >
          {options.map((option) => (
            <option key={option.value} value={option.value}>
              {option.label}
            </option>
          ))}
        </select>
        <ChevronDown
          className="pointer-events-none absolute right-2 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-ink-faint"
          aria-hidden="true"
        />
      </div>
    </div>
  );
}

/** 主体列：`user · process[pid]`，缺失字段以 — 占位，不伪造取值。 */
function ActorCell({ event, keyword }: { event: NormalizedEvent; keyword: string }) {
  const user = event.actor_user;
  const process = event.actor_process;
  if (!user && !process) {
    return <span className="text-ink-faint">—</span>;
  }
  return (
    <span className="flex min-w-0 items-center gap-1">
      {user ? (
        <span className="min-w-0 truncate text-ink">
          <HighlightedText text={user} keyword={keyword} />
        </span>
      ) : null}
      {user && process ? <span className="text-ink-faint">·</span> : null}
      {process ? (
        <span className="mono min-w-0 truncate text-ink-muted">
          <HighlightedText text={process} keyword={keyword} />
          {event.actor_pid != null ? <span className="text-ink-faint">[{event.actor_pid}]</span> : null}
        </span>
      ) : null}
    </span>
  );
}

/** 行展开面板：左侧原始日志证据，右侧 metadata 键值。 */
function EventDetail({ event, keyword }: { event: NormalizedEvent; keyword: string }) {
  const metadata = useMemo(() => orderMetadata(event.metadata), [event.metadata]);
  const fields: { label: string; value: string }[] = [
    { label: 'event_id', value: event.event_id },
    { label: 'batch_id', value: event.batch_id },
    { label: 'source_ip', value: event.source_ip ?? '—' },
    { label: 'resource_type', value: event.resource_type },
    { label: 'severity_hint', value: event.severity_hint },
  ];

  return (
    <div className="border-t border-line/60 bg-surface-sunken/40 px-4 py-3">
      <dl className="grid grid-cols-2 gap-x-6 gap-y-2 pb-3 sm:grid-cols-3 xl:grid-cols-5">
        {fields.map((field) => (
          <div key={field.label} className="min-w-0">
            <dt className="eyebrow">{field.label}</dt>
            <dd className="mono mt-0.5 truncate text-[11px] text-ink-muted" title={field.value}>
              {field.value}
            </dd>
          </div>
        ))}
      </dl>

      <div className="grid gap-4 border-t border-line/60 pt-3 xl:grid-cols-12">
        <div className="min-w-0 xl:col-span-7">
          <div className="mb-1.5 flex items-center justify-between gap-2">
            <div className="flex min-w-0 items-center gap-1.5">
              <span className="eyebrow">raw_log</span>
              <span className="chip">line {event.line_number}</span>
              <span className="chip">{event.platform}</span>
            </div>
            <CopyButton text={event.raw_log} label="复制原始日志" />
          </div>
          <pre className="code-block whitespace-pre-wrap break-words text-ink">
            <HighlightedText text={event.raw_log} keyword={keyword} />
          </pre>
        </div>

        <div className="min-w-0 xl:col-span-5">
          <div className="mb-1.5 flex items-center justify-between gap-2">
            <span className="eyebrow">metadata</span>
            <span className="mono text-[10px] text-ink-faint">{metadata.length} 个字段</span>
          </div>
          {metadata.length === 0 ? (
            <p className="rounded-md border border-dashed border-line px-3 py-4 text-center text-[11px] text-ink-faint">
              该事件无扩展 metadata 字段
            </p>
          ) : (
            <dl className="divide-y divide-line/60 rounded-md border border-line bg-canvas/60">
              {metadata.map(([key, value]) => {
                const formatted = formatMetadataValue(value);
                return (
                  <div key={key} className="flex items-start gap-3 px-3 py-1.5">
                    <dt className="mono w-28 shrink-0 truncate text-[11px] text-ink-faint" title={key}>
                      {key}
                    </dt>
                    <dd
                      className={cx('mono min-w-0 flex-1 break-words text-[11px]', formatted.tone)}
                      title={formatted.text}
                    >
                      {formatted.text}
                    </dd>
                  </div>
                );
              })}
            </dl>
          )}
        </div>
      </div>
    </div>
  );
}

interface PaginationBarProps {
  page: number;
  pageSize: number;
  total: number;
  disabled: boolean;
  onPageChange: (page: number) => void;
  onPageSizeChange: (pageSize: number) => void;
}

/** 底部专业分页栏：区间统计 + 页大小切换 + 页码窗口 + 页码跳转。 */
function PaginationBar({
  page,
  pageSize,
  total,
  disabled,
  onPageChange,
  onPageSizeChange,
}: PaginationBarProps) {
  const jumpId = useId();
  const [jump, setJump] = useState('');
  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  const from = total === 0 ? 0 : (page - 1) * pageSize + 1;
  const to = Math.min(total, page * pageSize);
  const pages = buildPageList(Math.min(page, totalPages), totalPages);

  const commitJump = () => {
    const text = jump.trim();
    if (!/^\d+$/.test(text)) return;
    const target = Math.min(Math.max(Number.parseInt(text, 10), 1), totalPages);
    onPageChange(target);
    setJump('');
  };

  return (
    <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 border-t border-line px-3 py-2">
      <div className="flex items-center gap-3">
        <p className="mono text-[11px] text-ink-muted">
          第 {formatCount(from)}–{formatCount(to)} 条 / 共 {formatCount(total)} 条
        </p>
        <div className="flex items-center gap-1" role="group" aria-label="页大小">
          <span className="text-[11px] text-ink-faint">每页</span>
          {PAGE_SIZES.map((size) => (
            <button
              key={size}
              type="button"
              disabled={disabled}
              aria-pressed={size === pageSize}
              onClick={() => onPageSizeChange(size)}
              className={cx('btn px-2 py-1', size === pageSize && 'btn-active')}
            >
              {size}
            </button>
          ))}
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <nav className="flex items-center gap-1" aria-label="分页导航">
          <button
            type="button"
            className="btn px-2 py-1"
            disabled={disabled || page <= 1}
            onClick={() => onPageChange(page - 1)}
            aria-label="上一页"
          >
            <ChevronLeft className="h-3.5 w-3.5" aria-hidden="true" />
            上一页
          </button>
          {pages.map((item, index) =>
            item === 'gap' ? (
              <span key={`gap-${index}`} className="mono px-1 text-[11px] text-ink-faint" aria-hidden="true">
                …
              </span>
            ) : (
              <button
                key={item}
                type="button"
                disabled={disabled}
                aria-current={item === page ? 'page' : undefined}
                onClick={() => onPageChange(item)}
                className={cx('btn mono px-2 py-1', item === page && 'btn-active')}
              >
                {item}
              </button>
            ),
          )}
          <button
            type="button"
            className="btn px-2 py-1"
            disabled={disabled || page >= totalPages}
            onClick={() => onPageChange(page + 1)}
            aria-label="下一页"
          >
            下一页
            <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
          </button>
        </nav>

        <div className="flex items-center gap-1.5">
          <label htmlFor={jumpId} className="text-[11px] text-ink-faint">
            跳转
          </label>
          <input
            id={jumpId}
            type="text"
            inputMode="numeric"
            value={jump}
            disabled={disabled}
            onChange={(event) => setJump(event.target.value.replace(/[^\d]/g, '').slice(0, 6))}
            onKeyDown={(event) => {
              if (event.key === 'Enter') {
                event.preventDefault();
                commitJump();
              }
            }}
            placeholder={String(Math.min(page, totalPages))}
            aria-label={`跳转到指定页（共 ${totalPages} 页）`}
            className="field mono w-16 px-2 py-1 text-center text-[12px]"
          />
          <span className="mono text-[11px] text-ink-faint">/ {formatCount(totalPages)} 页</span>
          <button
            type="button"
            className="btn px-2 py-1"
            disabled={disabled || jump.trim() === ''}
            onClick={commitJump}
          >
            跳转
          </button>
        </div>
      </div>
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* 页面                                                                 */
/* ------------------------------------------------------------------ */

export function LogsPage() {
  const { selectedBatchId, batches, dataVersion } = useSoc();
  const [searchParams, setSearchParams] = useSearchParams();

  /* 检索条件：keyword 为输入框草稿，filters.q 为已提交关键字（防抖或回车后写入）。 */
  const [keyword, setKeyword] = useState(() => searchParams.get('q') ?? '');
  const [committedKeyword, setCommittedKeyword] = useState(() => searchParams.get('q') ?? '');
  const [sourceType, setSourceType] = useState<SourceType | ''>(() =>
    normalizeSourceType(searchParams.get('source_type')),
  );
  const [riskDomain, setRiskDomain] = useState<RiskDomain | ''>('');
  const [action, setAction] = useState<ActionType | ''>('');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState<number>(DEFAULT_PAGE_SIZE);

  /* 结果集与请求态。 */
  const [items, setItems] = useState<NormalizedEvent[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [loadedOnce, setLoadedOnce] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [elapsedMs, setElapsedMs] = useState<number | null>(null);
  const [expandedIds, setExpandedIds] = useState<Set<string>>(() => new Set());
  const [refreshTick, setRefreshTick] = useState(0);

  const requestIdRef = useRef(0);
  const lastFetchAtRef = useRef(0);
  const throttleTimerRef = useRef<number | null>(null);
  const lastUrlWriteRef = useRef<string | null>(null);
  const previousBatchRef = useRef(selectedBatchId);

  const hasActiveFilters =
    committedKeyword.trim() !== '' || sourceType !== '' || riskDomain !== '' || action !== '';

  const selectedBatch = useMemo(
    () => batches.find((batch) => batch.batch_id === selectedBatchId) ?? null,
    [batches, selectedBatchId],
  );

  /* 关键字防抖：输入停顿 300ms 后提交；回车会直接提交并让本效果提前收尾。 */
  useEffect(() => {
    const next = keyword.trim();
    if (next === committedKeyword) return;
    const timer = window.setTimeout(() => {
      setCommittedKeyword(next);
      setPage(1);
    }, KEYWORD_DEBOUNCE_MS);
    return () => window.clearTimeout(timer);
  }, [keyword, committedKeyword]);

  const commitKeywordNow = () => {
    const next = keyword.trim();
    if (next === committedKeyword) return;
    setCommittedKeyword(next);
    setPage(1);
  };

  /* 把已提交条件回写地址栏（replace，不污染浏览历史），便于复制分享检索链接。 */
  useEffect(() => {
    const next = new URLSearchParams();
    if (committedKeyword) next.set('q', committedKeyword);
    if (sourceType) next.set('source_type', sourceType);
    const serialized = next.toString();
    if (serialized === searchParams.toString()) return;
    lastUrlWriteRef.current = serialized;
    setSearchParams(next, { replace: true });
  }, [committedKeyword, sourceType, searchParams, setSearchParams]);

  /* 外部跳转（如大屏 Top IP 再次点击）时按 URL 重新预填；自己写入的地址不再回灌。 */
  useEffect(() => {
    const serialized = searchParams.toString();
    if (lastUrlWriteRef.current === serialized) return;
    lastUrlWriteRef.current = null;
    const nextKeyword = searchParams.get('q') ?? '';
    const nextSource = normalizeSourceType(searchParams.get('source_type'));
    setKeyword(nextKeyword);
    setCommittedKeyword(nextKeyword);
    setSourceType(nextSource);
    setPage(1);
  }, [searchParams]);

  /* 批次切换后回到首页，避免停留在新批次中不存在的页码上。 */
  useEffect(() => {
    if (previousBatchRef.current === selectedBatchId) return;
    previousBatchRef.current = selectedBatchId;
    setPage(1);
  }, [selectedBatchId]);

  const fetchLogs = useCallback(async () => {
    const requestId = ++requestIdRef.current;
    const startedAt = performance.now();
    lastFetchAtRef.current = Date.now();
    setRefreshing(true);
    try {
      const query: LogQuery = {
        batch_id: selectedBatchId ?? undefined,
        source_type: sourceType || undefined,
        risk_domain: riskDomain || undefined,
        action: action || undefined,
        q: committedKeyword || undefined,
        page,
        page_size: pageSize,
      };
      const result = await searchLogs(query);
      if (requestId !== requestIdRef.current) return;
      setItems(result.items);
      setTotal(result.total);
      setError(null);
      setElapsedMs(Math.round(performance.now() - startedAt));
      setLoadedOnce(true);
    } catch (cause) {
      if (requestId !== requestIdRef.current) return;
      setError(describeError(cause));
    } finally {
      if (requestId === requestIdRef.current) {
        setLoading(false);
        setRefreshing(false);
      }
    }
  }, [selectedBatchId, sourceType, riskDomain, action, committedKeyword, page, pageSize]);

  useEffect(() => {
    void fetchLogs();
  }, [fetchLogs, refreshTick]);

  /* SSE 推送触发的刷新：节流到 500ms 一次，避免回放期间的高频请求风暴。 */
  useEffect(() => {
    if (dataVersion === 0 || throttleTimerRef.current !== null) return;
    const delay = Math.max(0, REFRESH_THROTTLE_MS - (Date.now() - lastFetchAtRef.current));
    throttleTimerRef.current = window.setTimeout(() => {
      throttleTimerRef.current = null;
      setRefreshTick((tick) => tick + 1);
    }, delay);
  }, [dataVersion]);

  useEffect(
    () => () => {
      if (throttleTimerRef.current !== null) {
        window.clearTimeout(throttleTimerRef.current);
        throttleTimerRef.current = null;
      }
    },
    [],
  );

  /* 页码越界（例如删除批次后总量收缩）时回落到最后一页。 */
  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  useEffect(() => {
    if (!loadedOnce || total === 0 || page <= totalPages) return;
    setPage(totalPages);
  }, [loadedOnce, total, page, totalPages]);

  const toggleExpand = (eventId: string) => {
    setExpandedIds((previous) => {
      const next = new Set(previous);
      if (next.has(eventId)) {
        next.delete(eventId);
      } else {
        next.add(eventId);
      }
      return next;
    });
  };

  const resetFilters = () => {
    setKeyword('');
    setCommittedKeyword('');
    setSourceType('');
    setRiskDomain('');
    setAction('');
    setPage(1);
  };

  const scopeLabel = selectedBatch
    ? `批次 ${selectedBatch.name}`
    : selectedBatchId
      ? `批次 ${selectedBatchId}`
      : '全部批次';

  const showSkeleton = loading && !loadedOnce;

  let body: ReactNode;
  if (showSkeleton) {
    body = Array.from({ length: 8 }, (_, index) => (
      <tr key={`skeleton-${index}`} className="border-b border-line/40">
        {Array.from({ length: COLUMN_COUNT }, (_, cell) => (
          <td key={cell} className="px-3 py-2.5">
            <span
              className={cx(
                'block h-2.5 animate-pulse rounded-sm bg-surface-raised',
                cell === 0 ? 'w-3' : cell === 5 ? 'w-24' : 'w-16',
              )}
            />
          </td>
        ))}
      </tr>
    ));
  } else if (items.length === 0) {
    body = (
      <tr>
        <td colSpan={COLUMN_COUNT} className="px-4 py-10">
          <div className="mx-auto flex max-w-md flex-col items-center gap-2 text-center">
            <Inbox className="h-4 w-4 text-ink-faint" strokeWidth={1.5} aria-hidden="true" />
            {error && !loadedOnce ? (
              <>
                <p className="text-[12px] text-ink-muted">未能取回事件数据</p>
                <p className="text-[11px] text-ink-faint">
                  请确认后端服务已启动后重试，检索条件不会丢失
                </p>
                <button type="button" onClick={() => void fetchLogs()} className="btn mt-1">
                  <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                  重试
                </button>
              </>
            ) : hasActiveFilters ? (
              <>
                <p className="text-[12px] text-ink-muted">当前筛选条件下无命中事件</p>
                <p className="text-[11px] text-ink-faint">
                  关键字同时匹配原始日志、目标资源、用户、进程、主机与来源 IP
                </p>
                <button type="button" onClick={resetFilters} className="btn mt-1">
                  <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                  重置筛选
                </button>
              </>
            ) : (
              <>
                <p className="text-[12px] text-ink-muted">暂无归一化事件</p>
                <p className="text-[11px] text-ink-faint">
                  前往日志接入页上传日志文件，或启动内置剧本回放生成事件
                </p>
                <Link to="/ingest" className="btn btn-primary mt-1">
                  前往日志接入
                  <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                </Link>
              </>
            )}
          </div>
        </td>
      </tr>
    );
  } else {
    body = items.map((event) => {
      const expanded = expandedIds.has(event.event_id);
      const outcome = OUTCOME_META[event.outcome] ?? OUTCOME_META.unknown;
      return (
        <Fragment key={event.event_id}>
          <tr
            onClick={() => toggleExpand(event.event_id)}
            className={cx(
              'cursor-pointer transition-colors',
              expanded ? 'bg-surface-raised/70' : 'hover:bg-surface-raised/40',
            )}
          >
            <td className="w-9 px-2 py-2 text-center">
              <button
                type="button"
                onClick={(click) => {
                  click.stopPropagation();
                  toggleExpand(event.event_id);
                }}
                aria-expanded={expanded}
                aria-label={expanded ? '收起事件详情' : '展开事件详情'}
                className="rounded p-0.5 text-ink-faint transition-colors hover:text-ink"
              >
                <ChevronRight
                  className={cx('h-3.5 w-3.5 transition-transform', expanded && 'rotate-90 text-ink-muted')}
                  aria-hidden="true"
                />
              </button>
            </td>
            <td
              className="mono whitespace-nowrap px-3 py-2 text-[11px] text-ink-muted"
              title={`${event.timestamp}（UTC）`}
            >
              {formatUtc(event.timestamp)}
            </td>
            <td className="whitespace-nowrap px-3 py-2">
              <SourceTypeBadge sourceType={event.source_type} />
            </td>
            <td className="max-w-[160px] px-3 py-2">
              <span className="mono block truncate text-[12px] text-ink" title={event.host}>
                <HighlightedText text={event.host} keyword={committedKeyword} />
              </span>
            </td>
            <td className="max-w-[230px] px-3 py-2 text-[12px]" title={actorSummary(event)}>
              <ActorCell event={event} keyword={committedKeyword} />
            </td>
            <td
              className="mono whitespace-nowrap px-3 py-2 text-[11px] text-ink-muted"
              title={ACTION_LABELS[event.action] ?? event.action}
            >
              {event.action}
            </td>
            <td className="max-w-[280px] px-3 py-2">
              {event.resource_target ? (
                <span
                  className="mono block truncate text-[12px] text-ink"
                  title={event.resource_target}
                >
                  <HighlightedText text={event.resource_target} keyword={committedKeyword} />
                </span>
              ) : (
                <span className="text-[12px] text-ink-faint" title="该事件无目标资源">
                  —
                </span>
              )}
            </td>
            <td className="whitespace-nowrap px-3 py-2">
              <span className="inline-flex items-center gap-1.5" title={`结果：${event.outcome}`}>
                <span className={cx('h-1.5 w-1.5 flex-none rounded-full', outcome.dot)} aria-hidden="true" />
                <span className={cx('mono text-[11px]', outcome.text)}>{event.outcome}</span>
              </span>
            </td>
            <td className="whitespace-nowrap px-3 py-2">
              <RiskDomainBadge riskDomain={event.risk_domain} />
            </td>
          </tr>
          {expanded ? (
            <tr className="bg-surface-sunken/40">
              <td colSpan={COLUMN_COUNT} className="p-0">
                <EventDetail event={event} keyword={committedKeyword} />
              </td>
            </tr>
          ) : null}
        </Fragment>
      );
    });
  }

  return (
    <div className="space-y-3">
      {/* 多条件检索栏 */}
      <section className="panel px-3 py-2.5" aria-label="日志检索条件">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
          <div className="relative min-w-[260px] flex-1">
            <Search
              className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-ink-faint"
              aria-hidden="true"
            />
            <input
              type="text"
              inputMode="search"
              enterKeyHint="search"
              value={keyword}
              onChange={(event) => setKeyword(event.target.value)}
              onKeyDown={(event) => {
                if (event.key === 'Enter') {
                  event.preventDefault();
                  commitKeywordNow();
                }
              }}
              placeholder="检索原始日志、IP、路径、命令或进程（回车立即查询）"
              aria-label="日志关键字"
              className="field pl-8 pr-8"
            />
            {keyword ? (
              <button
                type="button"
                onClick={() => {
                  setKeyword('');
                  setCommittedKeyword('');
                  setPage(1);
                }}
                aria-label="清空关键字"
                className="absolute right-2 top-1/2 -translate-y-1/2 rounded p-0.5 text-ink-faint transition-colors hover:text-ink"
              >
                <X className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
            ) : null}
          </div>

          <FilterSelect
            label="来源"
            value={sourceType}
            onChange={(value) => {
              setSourceType(normalizeSourceType(value));
              setPage(1);
            }}
            options={[
              { value: '', label: '全部' },
              ...SOURCE_TYPES.map((source) => ({ value: source, label: source })),
            ]}
          />
          <FilterSelect
            label="风险域"
            value={riskDomain}
            onChange={(value) => {
              setRiskDomain(value as RiskDomain | '');
              setPage(1);
            }}
            options={[
              { value: '', label: '全部' },
              ...RISK_DOMAINS.map((domain) => ({
                value: domain,
                label: `${domain} · ${RISK_DOMAIN_FILTER_LABELS[domain]}`,
              })),
            ]}
          />
          <FilterSelect
            label="动作"
            value={action}
            onChange={(value) => {
              setAction(value as ActionType | '');
              setPage(1);
            }}
            options={[
              { value: '', label: '全部' },
              ...ACTION_FILTERS.map((item) => ({
                value: item.value,
                label: `${item.value} · ${item.label}`,
              })),
            ]}
          />

          <button type="button" onClick={resetFilters} className="btn">
            <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
            重置筛选
          </button>

          <p className="mono ml-auto whitespace-nowrap text-[12px] text-ink" aria-live="polite">
            命中 <span className="font-medium">{formatCount(total)}</span> 条
            {elapsedMs != null ? (
              <span className="text-ink-faint"> · {formatCount(elapsedMs)} ms</span>
            ) : null}
          </p>
        </div>

        <p className="mt-2 text-[11px] text-ink-faint">
          范围：{scopeLabel} · 关键字同时匹配原始日志、目标资源、用户、进程、主机与来源 IP
        </p>
      </section>

      {/* 事件表格 */}
      <section className="panel flex min-w-0 flex-col" aria-label="归一化事件">
        <header className="panel-head">
          <div className="min-w-0">
            <h2 className="panel-title">归一化事件</h2>
            <p className="panel-note">
              GET /api/v1/logs · 点击任意行展开原始日志与 metadata 证据
            </p>
          </div>
          <div className="flex shrink-0 items-center gap-2">
            {refreshing ? (
              <span className="mono flex items-center gap-1.5 text-[11px] text-ink-faint" aria-live="polite">
                <RefreshCw className="h-3 w-3 animate-spin" aria-hidden="true" />
                同步中
              </span>
            ) : null}
            <button
              type="button"
              onClick={() => void fetchLogs()}
              disabled={refreshing}
              className="btn px-2 py-1"
            >
              <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
              刷新
            </button>
          </div>
        </header>

        {error ? (
          <div
            className="flex items-start gap-2 border-b border-line bg-security-critical/5 px-4 py-2.5 text-[12px] text-rose-300"
            role="alert"
          >
            <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span className="min-w-0 flex-1">检索失败：{error}</span>
            <button type="button" onClick={() => void fetchLogs()} className="btn px-2 py-1">
              重试
            </button>
          </div>
        ) : null}

        <div className="overflow-x-auto">
          <table className="w-full min-w-[1080px] border-collapse">
            <thead>
              <tr className="border-b border-line">
                <th scope="col" className="table-head w-9 px-2">
                  <span className="sr-only">展开详情</span>
                </th>
                <th scope="col" className="table-head">
                  UTC 时间
                </th>
                <th scope="col" className="table-head">
                  来源
                </th>
                <th scope="col" className="table-head">
                  主机
                </th>
                <th scope="col" className="table-head">
                  主体
                </th>
                <th scope="col" className="table-head">
                  动作
                </th>
                <th scope="col" className="table-head">
                  目标资源
                </th>
                <th scope="col" className="table-head">
                  结果
                </th>
                <th scope="col" className="table-head">
                  风险域
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line/60">{body}</tbody>
          </table>
        </div>

        <PaginationBar
          page={page}
          pageSize={pageSize}
          total={total}
          disabled={showSkeleton}
          onPageChange={(next) => setPage(next)}
          onPageSizeChange={(next) => {
            setPageSize(next);
            setPage(1);
          }}
        />
      </section>
    </div>
  );
}
