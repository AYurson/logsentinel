/**
 * 安全与隐私事件中心（`/incidents`）—— Phase 4 Wave 2 Task D
 *
 * 页面结构（高信息密度双栏工作台）：
 * 1. 顶部工具栏：风险域 / 严重级别 / 处置状态三组筛选 + 「导出批次报告」双格式按钮；
 * 2. 左栏事件列表：真实请求 `GET /api/v1/incidents`，随 SSE `dataVersion` 自动刷新；
 * 3. 右栏深度调查工作台：事件头部（徽章组 / 阶段链条 / 处置状态即时流转 / 单事件导出）
 *    + 跨日志攻击链时间线与主体-资源关系图谱双视图
 *    + 双向证据联动（点击时间线步骤或图谱节点 → 下方原始日志证据区立即筛选）
 *    + 原始日志证据区（等宽行号 / 来源 / UTC 时间 / 关键子串语义高亮）
 *    + AI / 模板研判面板（`POST /analyze`，LLM 优先、失败自动降级为本地模板）。
 *
 * 约定：
 * - 深链：选中事件写入 `?id=<incident_id>`，直接访问该地址可直达调查工作台；
 * - 不硬编码任何假数据：全部来自 `/api/v1/*`，空态按「基线洁净 / 回放中 / 筛选为空 / 尚无数据」分别引导；
 * - 语义色只表达风险域、级别与状态；选中态统一用 info 蓝，避免与风险语义混淆。
 */

import { Fragment, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { ReactNode, RefObject } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import {
  AlertTriangle,
  ArrowRight,
  ChevronLeft,
  ChevronRight,
  Clock,
  Crosshair,
  FileCode2,
  FileText,
  Loader2,
  RefreshCw,
  RotateCcw,
  Server,
  ShieldCheck,
  SlidersHorizontal,
  Sparkles,
  X,
} from 'lucide-react';
import {
  ApiRequestError,
  analyzeIncident,
  getIncidentDetail,
  getIncidentGraph,
  getReportExportUrl,
  listIncidents,
  updateIncidentStatus,
} from '../api/client';
import { useSoc } from '../context/SocContext';
import { AttackTimeline } from '../components/soc/AttackTimeline';
import {
  INCIDENT_STATUS_LABELS,
  IncidentStatusBadge,
  RISK_DOMAIN_LABELS,
  RiskDomainBadge,
  SEVERITY_LABELS,
  SeverityBadge,
  STAGE_LABELS,
  SourceTypeBadge,
  StageBadge,
} from '../components/soc/Badges';
import { IncidentGraphView } from '../components/soc/IncidentGraphView';
import { MarkdownPanel } from '../components/soc/MarkdownPanel';
import type {
  AnalysisSource,
  AttackChainStep,
  BatchSummary,
  EvidenceLine,
  GraphNode,
  GraphNodeCategory,
  Incident,
  IncidentAnalysis,
  IncidentDetail,
  IncidentGraph,
  IncidentPage,
  IncidentStatus,
  LlmCapability,
  ReportFormat,
  RiskDomain,
  Severity,
} from '../types/api';
import { INCIDENT_STATUS_ORDER } from '../types/api';

/* ------------------------------------------------------------------ */
/* 常量                                                                 */
/* ------------------------------------------------------------------ */

/** 事件列表分页大小（与后端 `page_size` 默认值一致）。 */
const PAGE_SIZE = 20;

/** 图谱画布高度：始终 >= 380px，大屏随视口高度舒展。 */
const GRAPH_HEIGHT = 'clamp(380px, 46vh, 540px)';

type FilterValue<T extends string> = T | 'all';

/** 调查视图分区：默认「全景」（链路与图谱在最上方，其余分区可切换或滚动查看）。 */
type ViewMode = 'overview' | 'chain' | 'evidence' | 'analysis';

const VIEW_TABS: { value: ViewMode; label: string }[] = [
  { value: 'overview', label: '全景' },
  { value: 'chain', label: '链路与图谱' },
  { value: 'evidence', label: '原始日志证据' },
  { value: 'analysis', label: '智能研判' },
];

/** 证据联动焦点：时间线步骤（告警）或图谱节点。 */
type FocusTarget = { kind: 'step'; id: string } | { kind: 'node'; id: string };

interface ActiveFocus {
  kind: 'step' | 'node';
  /** 时间线步骤的 alert_id 或图谱节点 id */
  id: string;
  /** 焦点名称（步骤标题 / 节点名） */
  label: string;
  /** 辅助说明（阶段 · 规则 / 节点类别） */
  sub: string | null;
  eventIds: string[];
}

type EmptyKind = 'baseline' | 'running' | 'filtered' | 'no-data' | 'error';

/** 图谱节点类别中文标签（与 IncidentGraphView 的图例文案保持一致）。 */
const NODE_CATEGORY_LABELS: Record<GraphNodeCategory, string> = {
  ip: '攻击源 IP',
  user: '系统账号',
  process: '执行进程',
  file: '敏感文件',
  device: '隐私设备',
};

/* ------------------------------------------------------------------ */
/* 工具函数                                                             */
/* ------------------------------------------------------------------ */

type ClassValue = string | false | null | undefined;

function cx(...parts: ClassValue[]): string {
  return parts.filter((part): part is string => typeof part === 'string' && part.length > 0).join(' ');
}

const ISO_OFFSET = /(?:Z|[+-]\d{2}:?\d{2})$/i;

function pad2(value: number): string {
  return String(value).padStart(2, '0');
}

/** 后端统一 ISO-8601 UTC；缺省时区后缀时按 UTC 解析，避免本地时区把链路时间整体偏移。 */
function parseUtc(timestamp: string): Date | null {
  const raw = typeof timestamp === 'string' ? timestamp.trim() : '';
  if (!raw) return null;
  const date = new Date(ISO_OFFSET.test(raw) ? raw : `${raw}Z`);
  return Number.isNaN(date.getTime()) ? null : date;
}

/** `2026-12-01 02:14:09`（UTC） */
function formatUtcFull(timestamp: string): string {
  const date = parseUtc(timestamp);
  if (!date) return typeof timestamp === 'string' && timestamp.trim() ? timestamp : '—';
  return (
    `${date.getUTCFullYear()}-${pad2(date.getUTCMonth() + 1)}-${pad2(date.getUTCDate())} ` +
    `${pad2(date.getUTCHours())}:${pad2(date.getUTCMinutes())}:${pad2(date.getUTCSeconds())}`
  );
}

/** `12-01 02:14:09`（UTC），用于列表卡片等窄空间 */
function formatUtcShort(timestamp: string): string {
  const date = parseUtc(timestamp);
  if (!date) return '—';
  return (
    `${pad2(date.getUTCMonth() + 1)}-${pad2(date.getUTCDate())} ` +
    `${pad2(date.getUTCHours())}:${pad2(date.getUTCMinutes())}:${pad2(date.getUTCSeconds())}`
  );
}

/** 时间跨度文案：`45 秒` / `2 分 13 秒` / `1 小时 5 分` / `1 天 3 小时`。 */
function formatDuration(from: string, to: string): string {
  const start = parseUtc(from);
  const end = parseUtc(to);
  if (!start || !end) return '—';
  const seconds = Math.max(0, Math.round((end.getTime() - start.getTime()) / 1000));
  if (seconds < 60) return `${seconds} 秒`;
  const minutes = Math.floor(seconds / 60);
  const restSeconds = seconds % 60;
  if (minutes < 60) return restSeconds > 0 ? `${minutes} 分 ${restSeconds} 秒` : `${minutes} 分`;
  const hours = Math.floor(minutes / 60);
  const restMinutes = minutes % 60;
  if (hours < 24) return restMinutes > 0 ? `${hours} 小时 ${restMinutes} 分` : `${hours} 小时`;
  const days = Math.floor(hours / 24);
  const restHours = hours % 24;
  return restHours > 0 ? `${days} 天 ${restHours} 小时` : `${days} 天`;
}

/** 后端 ID 形如 `evt_<32hex>`，展示时截断，完整值放 title。 */
function shortId(id: string | null | undefined): string {
  if (!id) return '—';
  return id.length > 14 ? `${id.slice(0, 12)}…` : id;
}

function errorMessage(error: unknown): string {
  if (error instanceof ApiRequestError) return error.detail;
  if (error instanceof Error) return error.message;
  return String(error);
}

/** 报告导出是浏览器直连的附件下载：后端带 `Content-Disposition`，点击即另存不离开页面。 */
function triggerDownload(url: string): void {
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.rel = 'noopener';
  anchor.style.display = 'none';
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
}

/* ------------------------------------------------------------------ */
/* 证据高亮                                                             */
/* ------------------------------------------------------------------ */

type HighlightKind = 'ip' | 'path' | 'command' | 'actor';

const HIGHLIGHT_STYLES: Record<HighlightKind, { label: string; mark: string; dot: string }> = {
  ip: {
    label: '攻击源 IP',
    mark: 'bg-security-critical/25 text-rose-200 ring-1 ring-inset ring-security-critical/40',
    dot: 'bg-security-critical',
  },
  path: {
    label: '敏感文件路径',
    mark: 'bg-privacy-sensitive/25 text-purple-200 ring-1 ring-inset ring-privacy-sensitive/40',
    dot: 'bg-privacy-sensitive',
  },
  command: {
    label: '命令 / 进程',
    mark: 'bg-security-high/25 text-orange-200 ring-1 ring-inset ring-security-high/40',
    dot: 'bg-security-high',
  },
  actor: {
    label: '账号 / 主体',
    mark: 'bg-info/20 text-sky-200 ring-1 ring-inset ring-info/35',
    dot: 'bg-info',
  },
};

const HIGHLIGHT_LEGEND: HighlightKind[] = ['ip', 'path', 'command', 'actor'];

const IPV4 = /^\d{1,3}(?:\.\d{1,3}){3}$/;
const IPV6 = /^[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,}$/i;
/** 常见提权 / 执行 / 采集类命令与守护进程名（后端 highlights 的 actor_process 取值）。 */
const COMMAND_NAMES =
  /^(sudo|su|doas|bash|sh|zsh|ksh|dash|login|sshd|sshd-session|ssh|scp|sftp|curl|wget|nc|ncat|netcat|python[\d.]*|perl|ruby|node|java|php|cron|crond|atd|systemd|systemctl|service|chmod|chown|chattr|dd|tar|zip|unzip|base64|openssl|cat|less|more|head|tail|cp|mv|rm|kill|pkg|apt|apt-get|yum|dnf|media-syncd)$/i;
/** 命令行内嵌形态，如 `a0="sudo"`、`sudo cat`：要求命令词两侧是非单词边界，避免误伤账号名。 */
const COMMAND_INLINE =
  /(?:^|[^\w.-])(sudo|su|sshd|bash|sh|python[\d.]*|perl|curl|wget|scp|nc|chmod|chown|cat|dd|tar|base64|openssl)(?:$|[^\w.-])/i;

/**
 * 按语义给高亮子串分类：攻击 IP → 玫红、敏感文件路径 → 紫、命令 / 进程 → 橙、账号 → 蓝。
 * 后端 `highlights` 是扁平字符串数组（source_ip / resource_target / actor_process / actor_user），
 * 这里只做展示层归类，不改变任何数据。
 */
function classifyHighlight(value: string): HighlightKind {
  if (IPV4.test(value) || IPV6.test(value)) return 'ip';
  if (value.startsWith('/') || value.includes('/')) return 'path';
  if (COMMAND_NAMES.test(value) || COMMAND_INLINE.test(value) || /\s/.test(value)) return 'command';
  return 'actor';
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

interface Segment {
  text: string;
  kind: HighlightKind | null;
}

/**
 * 把 `raw_log` 按 `highlights` 切成「普通文本 / 高亮片段」序列：
 * 从左到右扫描，同一位置命中多个子串时取更长的那个，匹配不区分大小写且不重叠。
 */
function splitHighlights(rawLog: string, highlights: string[]): Segment[] {
  const source = typeof rawLog === 'string' ? rawLog : '';
  if (!source) return [];

  const tokens = Array.from(
    new Set(
      (Array.isArray(highlights) ? highlights : [])
        .map((item) => (typeof item === 'string' ? item.trim() : ''))
        // 过短的单字符子串会在日志里满屏误命中，直接丢弃
        .filter((item) => item.length >= 2),
    ),
  );
  if (tokens.length === 0) return [{ text: source, kind: null }];

  const matchers = tokens.map((token) => ({
    kind: classifyHighlight(token),
    pattern: new RegExp(escapeRegExp(token), 'gi'),
  }));

  const segments: Segment[] = [];
  let cursor = 0;
  while (cursor < source.length) {
    let bestIndex = -1;
    let bestText = '';
    let bestKind: HighlightKind = 'actor';
    for (const matcher of matchers) {
      matcher.pattern.lastIndex = cursor;
      const hit = matcher.pattern.exec(source);
      if (!hit) continue;
      const index = hit.index;
      const text = hit[0];
      if (bestIndex < 0 || index < bestIndex || (index === bestIndex && text.length > bestText.length)) {
        bestIndex = index;
        bestText = text;
        bestKind = matcher.kind;
      }
    }
    if (bestIndex < 0 || bestText.length === 0) {
      segments.push({ text: source.slice(cursor), kind: null });
      break;
    }
    if (bestIndex > cursor) segments.push({ text: source.slice(cursor, bestIndex), kind: null });
    segments.push({ text: bestText, kind: bestKind });
    cursor = bestIndex + bestText.length;
  }
  return segments;
}

/* ------------------------------------------------------------------ */
/* 基础展示组件                                                         */
/* ------------------------------------------------------------------ */

/** 双风险域语义点：左半 / 右半各取一个语义色，直观表达「红橙 = 安全威胁、洋紫 = 隐私侵犯」。 */
function DualDot({ tones }: { tones: [string, string] }) {
  return (
    <svg className="h-2 w-2 flex-none" viewBox="0 0 8 8" aria-hidden="true">
      <path d="M4 0A4 4 0 0 0 4 8Z" fill={tones[0]} />
      <path d="M4 0A4 4 0 0 1 4 8Z" fill={tones[1]} />
    </svg>
  );
}

interface SegmentedOption<T extends string> {
  value: T;
  label: string;
  dot?: ReactNode;
  /** 选中态配色；缺省用 info 蓝 */
  activeClass?: string;
}

interface SegmentedProps<T extends string> {
  label: string;
  options: SegmentedOption<T>[];
  value: T;
  onChange: (value: T) => void;
}

/** 分段切换控件：1px 细边框 + 画布底色，选中态只加微透明语义底色，不做发光。 */
function Segmented<T extends string>({ label, options, value, onChange }: SegmentedProps<T>) {
  return (
    <div className="flex min-w-0 items-center gap-2">
      <span className="eyebrow hidden shrink-0 sm:inline">{label}</span>
      <div
        className="inline-flex flex-wrap items-center gap-0.5 rounded-md border border-line bg-canvas p-0.5"
        role="group"
        aria-label={`${label}筛选`}
      >
        {options.map((option) => {
          const active = option.value === value;
          return (
            <button
              key={option.value}
              type="button"
              aria-pressed={active}
              onClick={() => {
                if (!active) onChange(option.value);
              }}
              className={cx(
                'inline-flex items-center gap-1.5 rounded px-2 py-1 text-[12px] leading-none transition-colors',
                active
                  ? (option.activeClass ?? 'bg-info/10 text-sky-300 ring-1 ring-inset ring-info/35')
                  : 'text-ink-muted hover:bg-surface-raised hover:text-ink',
              )}
            >
              {option.dot}
              {option.label}
            </button>
          );
        })}
      </div>
    </div>
  );
}

interface MetaCellProps {
  icon?: ReactNode;
  label: string;
  value: string;
  mono?: boolean;
  title?: string;
}

function MetaCell({ icon, label, value, mono = false, title }: MetaCellProps) {
  return (
    <div className="min-w-0">
      <div className="flex items-center gap-1.5 text-[11px] text-ink-faint">
        {icon}
        <span>{label}</span>
      </div>
      <p
        className={cx('mt-0.5 truncate text-[13px] text-ink', mono && 'mono text-[12px]')}
        title={title ?? value}
      >
        {value}
      </p>
    </div>
  );
}

/** 研判来源小徽标（列表卡片用）：AI 研判青蓝、模板研判琥珀。 */
function AnalysisChip({ source, className }: { source: AnalysisSource; className?: string }) {
  const ai = source === 'openai_compatible';
  return (
    <span className={cx('chip', className)} title={ai ? '已生成 AI 研判' : '已生成本地模板研判'}>
      <span
        className={cx('h-1.5 w-1.5 flex-none rounded-full', ai ? 'bg-info' : 'bg-caution')}
        aria-hidden="true"
      />
      {ai ? 'AI 研判' : '模板研判'}
    </span>
  );
}

/** 研判来源徽标（研判面板用）：AI 研判 · OpenAI 兼容 vs 本地模板研判 · 离线兜底。 */
function AnalysisSourceBadge({ source }: { source: AnalysisSource | null }) {
  if (source === 'openai_compatible') {
    return (
      <span className="inline-flex items-center gap-1.5 whitespace-nowrap rounded border border-info/40 bg-info/10 px-1.5 py-0.5 text-[11px] font-medium leading-none text-sky-300">
        <span className="h-1.5 w-1.5 flex-none rounded-full bg-info" aria-hidden="true" />
        AI 研判 · OpenAI 兼容
      </span>
    );
  }
  if (source === 'template_fallback') {
    return (
      <span className="inline-flex items-center gap-1.5 whitespace-nowrap rounded border border-caution/40 bg-caution/10 px-1.5 py-0.5 text-[11px] font-medium leading-none text-amber-300">
        <span className="h-1.5 w-1.5 flex-none rounded-full bg-caution" aria-hidden="true" />
        本地模板研判 · 离线兜底
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap rounded border border-line-strong bg-surface-raised px-1.5 py-0.5 text-[11px] font-medium leading-none text-ink-muted">
      <span className="h-1.5 w-1.5 flex-none rounded-full bg-ink-faint" aria-hidden="true" />
      尚未研判
    </span>
  );
}

/* ------------------------------------------------------------------ */
/* 顶部工具栏                                                           */
/* ------------------------------------------------------------------ */

const DOMAIN_FILTERS: SegmentedOption<FilterValue<RiskDomain>>[] = [
  { value: 'all', label: '全部' },
  {
    value: 'security',
    label: RISK_DOMAIN_LABELS.security,
    dot: <DualDot tones={['#F43F5E', '#F97316']} />,
    activeClass: 'bg-security-critical/10 text-rose-300 ring-1 ring-inset ring-security-critical/40',
  },
  {
    value: 'privacy',
    label: RISK_DOMAIN_LABELS.privacy,
    dot: <DualDot tones={['#A855F7', '#EC4899']} />,
    activeClass: 'bg-privacy-sensitive/10 text-purple-300 ring-1 ring-inset ring-privacy-sensitive/40',
  },
];

const SEVERITY_FILTERS: SegmentedOption<FilterValue<Severity>>[] = [
  { value: 'all', label: '全部' },
  { value: 'critical', label: SEVERITY_LABELS.critical },
  { value: 'high', label: SEVERITY_LABELS.high },
  { value: 'medium', label: SEVERITY_LABELS.medium },
  { value: 'low', label: SEVERITY_LABELS.low },
];

const STATUS_FILTERS: SegmentedOption<FilterValue<IncidentStatus>>[] = [
  { value: 'all', label: '全部' },
  ...INCIDENT_STATUS_ORDER.map((status) => ({
    value: status,
    label: INCIDENT_STATUS_LABELS[status],
  })),
];

interface FilterToolbarProps {
  riskDomain: FilterValue<RiskDomain>;
  severity: FilterValue<Severity>;
  status: FilterValue<IncidentStatus>;
  onRiskDomainChange: (value: FilterValue<RiskDomain>) => void;
  onSeverityChange: (value: FilterValue<Severity>) => void;
  onStatusChange: (value: FilterValue<IncidentStatus>) => void;
  hasActiveFilters: boolean;
  onResetFilters: () => void;
  /** 导出范围文案：当前批次名或「全部批次」 */
  exportScope: string;
  onExport: (format: ReportFormat) => void;
}

function FilterToolbar({
  riskDomain,
  severity,
  status,
  onRiskDomainChange,
  onSeverityChange,
  onStatusChange,
  hasActiveFilters,
  onResetFilters,
  exportScope,
  onExport,
}: FilterToolbarProps) {
  return (
    <section className="panel px-3 py-2.5" aria-label="事件筛选与报告导出">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
        <Segmented
          label="风险域"
          options={DOMAIN_FILTERS}
          value={riskDomain}
          onChange={onRiskDomainChange}
        />
        <Segmented
          label="严重级别"
          options={SEVERITY_FILTERS}
          value={severity}
          onChange={onSeverityChange}
        />
        <Segmented
          label="处置状态"
          options={STATUS_FILTERS}
          value={status}
          onChange={onStatusChange}
        />
        {hasActiveFilters ? (
          <button type="button" className="btn h-7 px-2 text-[11px]" onClick={onResetFilters}>
            <RotateCcw className="h-3 w-3" aria-hidden="true" />
            重置筛选
          </button>
        ) : null}

        <div className="ml-auto flex flex-wrap items-center justify-end gap-2">
          <span className="eyebrow">导出批次报告</span>
          <span className="chip max-w-[220px] truncate" title={`导出范围：${exportScope}`}>
            范围 · {exportScope}
          </span>
          <button
            type="button"
            className="btn"
            onClick={() => onExport('markdown')}
            title={`导出「${exportScope}」的 Markdown 审计报告`}
          >
            <FileText className="h-3.5 w-3.5" aria-hidden="true" />
            Markdown <span className="mono text-ink-faint">.md</span>
          </button>
          <button
            type="button"
            className="btn"
            onClick={() => onExport('html')}
            title={`导出「${exportScope}」的 HTML 审计报告`}
          >
            <FileCode2 className="h-3.5 w-3.5" aria-hidden="true" />
            HTML <span className="mono text-ink-faint">.html</span>
          </button>
        </div>
      </div>
    </section>
  );
}

/* ------------------------------------------------------------------ */
/* 左栏：事件列表                                                       */
/* ------------------------------------------------------------------ */

interface IncidentCardProps {
  incident: Incident;
  active: boolean;
  onSelect: (incidentId: string) => void;
}

function IncidentCard({ incident, active, onSelect }: IncidentCardProps) {
  const span = `${formatUtcShort(incident.first_seen)} → ${formatUtcShort(incident.last_seen)} · ${formatDuration(
    incident.first_seen,
    incident.last_seen,
  )}`;
  return (
    <li>
      <button
        type="button"
        aria-current={active ? 'true' : undefined}
        onClick={() => onSelect(incident.incident_id)}
        className={cx(
          'group relative block w-full rounded-md border px-3 py-2.5 text-left transition-colors',
          active
            ? 'border-line-strong bg-surface-raised'
            : 'border-line bg-surface hover:border-line-strong hover:bg-surface-raised/50',
        )}
      >
        {/* 选中态：左侧 2px info 高亮条（非选中态保留轨道，hover 时微微显形） */}
        <span
          className={cx(
            'absolute bottom-1.5 left-0 top-1.5 w-0.5 rounded-full transition-colors',
            active ? 'bg-info' : 'bg-transparent group-hover:bg-line-strong',
          )}
          aria-hidden="true"
        />
        <span className="flex flex-wrap items-center gap-1.5">
          <SeverityBadge severity={incident.severity} />
          <RiskDomainBadge riskDomain={incident.risk_domain} />
          {incident.analysis_source ? (
            <AnalysisChip source={incident.analysis_source} className="ml-auto" />
          ) : null}
          <IncidentStatusBadge
            status={incident.status}
            className={incident.analysis_source ? undefined : 'ml-auto'}
          />
        </span>
        <span
          className="mt-1.5 line-clamp-2 block text-[13px] font-medium leading-snug text-ink"
          title={incident.title}
        >
          {incident.title}
        </span>
        <dl className="mt-1.5 grid grid-cols-[auto_minmax(0,1fr)] items-baseline gap-x-2 gap-y-0.5 text-[11px]">
          <dt className="text-ink-faint">主机</dt>
          <dd className="mono truncate text-ink-muted" title={incident.host}>
            {incident.host || '—'}
          </dd>
          <dt className="text-ink-faint">链路</dt>
          <dd className="mono text-ink-muted">
            {incident.stages.length} 阶段 · {incident.alert_count} 告警
          </dd>
          <dt className="text-ink-faint">跨度</dt>
          <dd
            className="mono truncate text-ink-muted"
            title={`${formatUtcFull(incident.first_seen)} → ${formatUtcFull(incident.last_seen)} UTC`}
          >
            {span}
          </dd>
        </dl>
      </button>
    </li>
  );
}

interface ListEmptyStateProps {
  kind: EmptyKind;
  batch: BatchSummary | null;
  error: string | null;
  hasActiveFilters: boolean;
  onResetFilters: () => void;
  onRetry: () => void;
}

/** 列表空态：基线批次给出翠绿「零高危事件 · 基线洁净」反馈，其余情况分别引导。 */
function ListEmptyState({
  kind,
  batch,
  error,
  hasActiveFilters,
  onResetFilters,
  onRetry,
}: ListEmptyStateProps) {
  if (kind === 'baseline') {
    return (
      <div className="m-2 rounded-md border border-baseline/30 bg-baseline/5 px-3 py-5 text-center">
        <ShieldCheck className="mx-auto h-5 w-5 text-baseline" aria-hidden="true" />
        <p className="mt-2 text-[13px] font-medium text-emerald-300">零高危事件 · 基线洁净</p>
        <p className="mt-1 text-[11px] leading-relaxed text-ink-muted">
          {batch
            ? `批次「${batch.name}」共解析 ${batch.total_events} 条日志，触发告警 ${batch.total_alerts} 条。`
            : '该批次未关联出任何安全或隐私事件。'}
        </p>
        {hasActiveFilters ? (
          <p className="mt-1 text-[11px] text-ink-faint">当前筛选条件下同样为空。</p>
        ) : null}
      </div>
    );
  }
  if (kind === 'running') {
    return (
      <div className="flex flex-col items-center gap-2 px-4 py-10 text-center">
        <Loader2 className="h-4 w-4 animate-spin text-info" aria-hidden="true" />
        <p className="text-[13px] text-ink-muted">批次仍在回放分析中</p>
        <p className="text-[11px] leading-relaxed text-ink-faint">
          关联出的事件会通过 SSE 实时推送，列表将自动刷新。
        </p>
      </div>
    );
  }
  if (kind === 'error') {
    return (
      <div className="flex flex-col items-center gap-2 px-4 py-10 text-center">
        <AlertTriangle className="h-5 w-5 text-security-critical" aria-hidden="true" />
        <p className="text-[13px] text-ink-muted">事件列表加载失败</p>
        <p className="max-w-xs break-words text-[11px] leading-relaxed text-ink-faint">{error}</p>
        <button type="button" className="btn mt-1" onClick={onRetry}>
          <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
          重试
        </button>
      </div>
    );
  }
  if (kind === 'filtered') {
    return (
      <div className="flex flex-col items-center gap-2 px-4 py-10 text-center">
        <p className="text-[13px] text-ink-muted">当前筛选条件下没有事件</p>
        <p className="text-[11px] leading-relaxed text-ink-faint">
          可放宽风险域 / 严重级别 / 处置状态筛选后重试。
        </p>
        <button type="button" className="btn mt-1" onClick={onResetFilters}>
          <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
          重置筛选
        </button>
      </div>
    );
  }
  return (
    <div className="flex flex-col items-center gap-2 px-4 py-10 text-center">
      <p className="text-[13px] text-ink-muted">尚未关联出任何事件</p>
      <p className="text-[11px] leading-relaxed text-ink-faint">
        启动仿真剧本回放或上传日志后，跨日志关联出的事件会出现在这里。
      </p>
      <Link className="btn mt-1" to="/ingest">
        前往日志接入与回放
      </Link>
    </div>
  );
}

interface IncidentListPanelProps {
  list: IncidentPage | null;
  fetching: boolean;
  error: string | null;
  selectedId: string | null;
  onSelect: (incidentId: string) => void;
  page: number;
  onPageChange: (page: number) => void;
  emptyKind: EmptyKind | null;
  batch: BatchSummary | null;
  hasActiveFilters: boolean;
  onResetFilters: () => void;
  onRetry: () => void;
}

function IncidentListPanel({
  list,
  fetching,
  error,
  selectedId,
  onSelect,
  page,
  onPageChange,
  emptyKind,
  batch,
  hasActiveFilters,
  onResetFilters,
  onRetry,
}: IncidentListPanelProps) {
  const total = list?.total ?? 0;
  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  const scope = batch ? `批次「${batch.name}」` : '全部批次';

  return (
    <aside
      className="panel flex flex-col lg:sticky lg:top-20 lg:max-h-[calc(100vh-6rem)]"
      aria-label="事件列表"
    >
      <div className="panel-head">
        <div className="min-w-0">
          <h2 className="panel-title">事件列表</h2>
          <p className="panel-note truncate" title={`${scope} · 共 ${total} 起事件`}>
            {scope} · 共 {total} 起
          </p>
        </div>
        <button
          type="button"
          className="btn h-7 shrink-0 px-2 text-[11px]"
          onClick={onRetry}
          disabled={fetching}
          title="手动刷新事件列表"
        >
          <RefreshCw className={cx('h-3 w-3', fetching && 'animate-spin')} aria-hidden="true" />
          刷新
        </button>
      </div>

      <div className="max-h-[440px] min-h-0 flex-1 overflow-y-auto lg:max-h-none">
        {list === null ? (
          error ? (
            <ListEmptyState
              kind="error"
              batch={batch}
              error={error}
              hasActiveFilters={hasActiveFilters}
              onResetFilters={onResetFilters}
              onRetry={onRetry}
            />
          ) : (
            <ul className="flex flex-col gap-1.5 p-2" aria-hidden="true">
              {[0, 1, 2, 3, 4, 5].map((index) => (
                <li
                  key={index}
                  className="h-[108px] animate-pulse rounded-md border border-line bg-surface-raised/40"
                />
              ))}
            </ul>
          )
        ) : list.items.length === 0 ? (
          emptyKind ? (
            <ListEmptyState
              kind={emptyKind}
              batch={batch}
              error={error}
              hasActiveFilters={hasActiveFilters}
              onResetFilters={onResetFilters}
              onRetry={onRetry}
            />
          ) : null
        ) : (
          <ul className="flex flex-col gap-1.5 p-2">
            {list.items.map((incident) => (
              <IncidentCard
                key={incident.incident_id}
                incident={incident}
                active={incident.incident_id === selectedId}
                onSelect={onSelect}
              />
            ))}
          </ul>
        )}
      </div>

      <div className="flex items-center justify-between gap-2 border-t border-line px-3 py-2">
        <span className="mono text-[11px] text-ink-faint">
          第 {Math.min(page, totalPages)} / {totalPages} 页
        </span>
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            className="btn h-7 px-2 text-[11px]"
            disabled={page <= 1 || fetching}
            onClick={() => onPageChange(page - 1)}
          >
            <ChevronLeft className="h-3 w-3" aria-hidden="true" />
            上一页
          </button>
          <button
            type="button"
            className="btn h-7 px-2 text-[11px]"
            disabled={page >= totalPages || fetching}
            onClick={() => onPageChange(page + 1)}
          >
            下一页
            <ChevronRight className="h-3 w-3" aria-hidden="true" />
          </button>
        </div>
      </div>
    </aside>
  );
}

/* ------------------------------------------------------------------ */
/* 右栏：事件头部                                                       */
/* ------------------------------------------------------------------ */

interface IncidentHeaderProps {
  detail: IncidentDetail;
  statusSaving: IncidentStatus | null;
  statusNote: { tone: 'ok' | 'error'; text: string } | null;
  onChangeStatus: (status: IncidentStatus) => void;
  onExport: (format: ReportFormat) => void;
  syncing: boolean;
}

function IncidentHeader({
  detail,
  statusSaving,
  statusNote,
  onChangeStatus,
  onExport,
  syncing,
}: IncidentHeaderProps) {
  const stages = useMemo(() => Array.from(new Set(detail.stages)), [detail.stages]);

  return (
    <section className="panel" aria-label="事件概览">
      <div className="panel-head">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-1.5">
            <SeverityBadge severity={detail.severity} />
            <RiskDomainBadge riskDomain={detail.risk_domain} />
            <IncidentStatusBadge status={detail.status} />
            <span className="chip" title={`事件 ID：${detail.incident_id}`}>
              {shortId(detail.incident_id)}
            </span>
            <span className="chip" title={`所属批次：${detail.batch_id}`}>
              批次 {shortId(detail.batch_id)}
            </span>
            {syncing ? (
              <span className="chip" title="正在与后端同步最新数据">
                <Loader2 className="h-3 w-3 animate-spin" aria-hidden="true" />
                同步中
              </span>
            ) : null}
          </div>
          <h2 className="mt-2 text-[15px] font-semibold leading-snug tracking-tight text-ink">
            {detail.title}
          </h2>
          {detail.summary ? (
            <p className="mt-1 text-[12px] leading-relaxed text-ink-muted">{detail.summary}</p>
          ) : null}
        </div>
        <div className="flex shrink-0 flex-wrap items-center gap-1.5">
          <button
            type="button"
            className="btn"
            onClick={() => onExport('markdown')}
            title="导出该事件的 Markdown 审计报告"
          >
            <FileText className="h-3.5 w-3.5" aria-hidden="true" />
            导出 MD
          </button>
          <button
            type="button"
            className="btn"
            onClick={() => onExport('html')}
            title="导出该事件的 HTML 审计报告"
          >
            <FileCode2 className="h-3.5 w-3.5" aria-hidden="true" />
            导出 HTML
          </button>
        </div>
      </div>

      <div className="grid gap-x-6 gap-y-3 px-4 py-3 sm:grid-cols-2 xl:grid-cols-4">
        <MetaCell
          icon={<Server className="h-3 w-3" aria-hidden="true" />}
          label="受影响主机"
          value={detail.host || '—'}
          mono
        />
        <MetaCell
          icon={<Clock className="h-3 w-3" aria-hidden="true" />}
          label="首次出现（UTC）"
          value={formatUtcFull(detail.first_seen)}
          mono
        />
        <MetaCell
          icon={<Clock className="h-3 w-3" aria-hidden="true" />}
          label="最近活动（UTC）"
          value={formatUtcFull(detail.last_seen)}
          mono
        />
        <MetaCell
          label="时间跨度"
          value={`${formatDuration(detail.first_seen, detail.last_seen)} · ${detail.alert_count} 条告警`}
        />
      </div>

      <div className="flex flex-wrap items-center gap-x-2 gap-y-1.5 border-t border-line px-4 py-2.5">
        <span className="eyebrow">阶段链条</span>
        {stages.length === 0 ? (
          <span className="text-[12px] text-ink-faint">未标注攻击阶段</span>
        ) : (
          stages.map((stage, index) => (
            <Fragment key={`${stage}-${index}`}>
              {index > 0 ? (
                <ArrowRight className="h-3 w-3 flex-none text-ink-faint" aria-hidden="true" />
              ) : null}
              <StageBadge stage={stage} />
            </Fragment>
          ))
        )}
        <span className="mono ml-auto text-[11px] text-ink-faint">
          命中规则 {detail.rule_ids.length} 条 · 证据 {detail.evidence.length} 行
        </span>
      </div>

      {detail.rule_ids.length > 0 ? (
        <div className="flex flex-wrap items-center gap-1.5 border-t border-line px-4 py-2">
          <span className="eyebrow">命中规则</span>
          {detail.rule_ids.map((ruleId) => (
            <span key={ruleId} className="chip" title={`规则 ID：${ruleId}`}>
              {ruleId}
            </span>
          ))}
        </div>
      ) : null}

      <div className="flex flex-wrap items-center gap-x-3 gap-y-2 border-t border-line px-4 py-2.5">
        <span className="eyebrow">处置流转</span>
        <div
          className="inline-flex flex-wrap items-center gap-0.5 rounded-md border border-line bg-canvas p-0.5"
          role="group"
          aria-label="处置状态流转"
        >
          {INCIDENT_STATUS_ORDER.map((status) => {
            const current = status === detail.status;
            return (
              <button
                key={status}
                type="button"
                aria-pressed={current}
                disabled={statusSaving !== null}
                onClick={() => onChangeStatus(status)}
                title={current ? `当前状态：${INCIDENT_STATUS_LABELS[status]}` : `流转为「${INCIDENT_STATUS_LABELS[status]}」`}
                className={cx(
                  'inline-flex items-center gap-1.5 rounded px-2 py-1 text-[12px] leading-none transition-colors disabled:cursor-not-allowed',
                  current
                    ? 'bg-surface-raised text-ink ring-1 ring-inset ring-line-strong'
                    : 'text-ink-muted hover:bg-surface-raised hover:text-ink disabled:opacity-50',
                )}
              >
                {statusSaving === status ? (
                  <Loader2 className="h-3 w-3 animate-spin" aria-hidden="true" />
                ) : null}
                {INCIDENT_STATUS_LABELS[status]}
              </button>
            );
          })}
        </div>
        {statusNote ? (
          <span
            className={cx(
              'text-[11px]',
              statusNote.tone === 'ok' ? 'text-emerald-300' : 'text-rose-300',
            )}
          >
            {statusNote.text}
          </span>
        ) : (
          <span className="text-[11px] text-ink-faint">
            点击即持久化到后端，并同步刷新左侧列表
          </span>
        )}
      </div>
    </section>
  );
}

/* ------------------------------------------------------------------ */
/* 右栏：链路与图谱双视图                                               */
/* ------------------------------------------------------------------ */

interface ChainGraphSectionProps {
  detail: IncidentDetail;
  graph: IncidentGraph | null;
  graphLoading: boolean;
  graphError: string | null;
  activeAlertId: string | null;
  selectedNodeId: string | null;
  onSelectStep: (step: AttackChainStep) => void;
  onSelectNode: (node: GraphNode | null) => void;
}

function ChainGraphSection({
  detail,
  graph,
  graphLoading,
  graphError,
  activeAlertId,
  selectedNodeId,
  onSelectStep,
  onSelectNode,
}: ChainGraphSectionProps) {
  return (
    <div className="grid gap-4 min-[1680px]:grid-cols-12">
      <section
        className="panel flex min-w-0 flex-col min-[1680px]:order-2 min-[1680px]:col-span-7"
        aria-label="主体-资源关系图谱"
      >
        <div className="panel-head">
          <div className="min-w-0">
            <h3 className="panel-title">主体-资源关系图谱</h3>
            <p className="panel-note">
              点击节点联动下方证据 · 拖拽平移 · 滚轮缩放 · 再次点击取消选中
            </p>
          </div>
          <span className="chip shrink-0">
            {graph ? `${graph.nodes.length} 节点 · ${graph.links.length} 关系` : '—'}
          </span>
        </div>
        {graphError ? (
          <p className="border-b border-line px-4 py-2 text-[11px] text-rose-300">
            图谱加载失败：{graphError}
          </p>
        ) : null}
        <IncidentGraphView
          graph={graph}
          loading={graphLoading}
          selectedNodeId={selectedNodeId}
          onSelectNode={onSelectNode}
          height={GRAPH_HEIGHT}
        />
      </section>

      <section
        className="panel flex min-w-0 flex-col min-[1680px]:order-1 min-[1680px]:col-span-5"
        aria-label="跨日志攻击链时间线"
      >
        <div className="panel-head">
          <div className="min-w-0">
            <h3 className="panel-title">跨日志攻击链时间线</h3>
            <p className="panel-note">
              点击任一步骤，下方原始日志证据区立即筛选该步骤命中的事件
            </p>
          </div>
          <span className="chip shrink-0">{detail.timeline.length} 步</span>
        </div>
        <div className="max-h-[460px] min-h-0 overflow-y-auto px-2 py-2 min-[1680px]:max-h-[600px] min-[1680px]:flex-1">
          <AttackTimeline
            steps={detail.timeline}
            activeAlertId={activeAlertId}
            onSelectAlert={onSelectStep}
          />
        </div>
      </section>
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* 右栏：原始日志证据区                                                 */
/* ------------------------------------------------------------------ */

interface EvidenceRowProps {
  line: EvidenceLine;
  /** 当前处于联动聚焦态：整行抬升并加左侧 info 高亮条 */
  focused: boolean;
}

function EvidenceRow({ line, focused }: EvidenceRowProps) {
  const segments = useMemo(() => splitHighlights(line.raw_log, line.highlights), [
    line.raw_log,
    line.highlights,
  ]);

  return (
    <li className={cx('relative flex gap-3 px-4 py-2.5', focused && 'bg-surface-raised/60')}>
      {focused ? (
        <span
          className="absolute bottom-1.5 left-0 top-1.5 w-0.5 rounded-full bg-info"
          aria-hidden="true"
        />
      ) : null}
      <span
        className="mono w-12 shrink-0 pt-0.5 text-right text-[11px] text-ink-faint"
        title={`原始文件行号：${line.line_number}`}
      >
        #{line.line_number}
      </span>
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
          <SourceTypeBadge sourceType={line.source_type} />
          <time
            className="mono text-[11px] text-ink-muted"
            dateTime={line.timestamp}
            title="事件时间（UTC）"
          >
            {formatUtcFull(line.timestamp)} <span className="text-ink-faint">UTC</span>
          </time>
          <span className="mono text-[11px] text-ink-faint" title={`事件 ID：${line.event_id}`}>
            {shortId(line.event_id)}
          </span>
          {line.alert_id ? (
            <span className="mono text-[11px] text-ink-faint" title={`所属告警：${line.alert_id}`}>
              告警 {shortId(line.alert_id)}
            </span>
          ) : null}
        </div>
        <p className="mono mt-1.5 whitespace-pre-wrap break-all text-[11px] leading-[1.7] text-ink/90">
          {segments.map((segment, index) =>
            segment.kind ? (
              <mark
                key={index}
                className={cx('rounded-[2px] px-[1px]', HIGHLIGHT_STYLES[segment.kind].mark)}
                title={HIGHLIGHT_STYLES[segment.kind].label}
              >
                {segment.text}
              </mark>
            ) : (
              <Fragment key={index}>{segment.text}</Fragment>
            ),
          )}
        </p>
      </div>
    </li>
  );
}

interface EvidencePanelProps {
  panelRef: RefObject<HTMLDivElement>;
  total: number;
  lines: EvidenceLine[];
  focus: ActiveFocus | null;
  sort: 'time' | 'line';
  onSortChange: (sort: 'time' | 'line') => void;
  onClearFocus: () => void;
}

function EvidencePanel({
  panelRef,
  total,
  lines,
  focus,
  sort,
  onSortChange,
  onClearFocus,
}: EvidencePanelProps) {
  return (
    <section ref={panelRef} className="panel scroll-mt-20" aria-label="原始日志证据">
      <div className="panel-head">
        <div className="min-w-0">
          <h3 className="panel-title">原始日志证据</h3>
          <p className="panel-note">
            等宽字体保留原始日志格式，行号与时间均为后端归一化结果；彩色标记为规则命中的关键子串
          </p>
        </div>
        <div
          className="inline-flex shrink-0 items-center gap-0.5 rounded-md border border-line bg-canvas p-0.5"
          role="group"
          aria-label="证据排序"
        >
          {(['time', 'line'] as const).map((option) => (
            <button
              key={option}
              type="button"
              aria-pressed={sort === option}
              onClick={() => onSortChange(option)}
              className={cx(
                'rounded px-2 py-1 text-[11px] leading-none transition-colors',
                sort === option
                  ? 'bg-surface-raised text-ink ring-1 ring-inset ring-line-strong'
                  : 'text-ink-muted hover:text-ink',
              )}
            >
              {option === 'time' ? '时间序' : '行号序'}
            </button>
          ))}
        </div>
      </div>

      {focus ? (
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1.5 border-b border-info/25 bg-info/5 px-4 py-2">
          <Crosshair className="h-3.5 w-3.5 flex-none text-info" aria-hidden="true" />
          <span className="min-w-0 text-[12px] text-ink">
            当前聚焦：{focus.kind === 'node' ? '节点' : '链路步骤'}{' '}
            <span className="mono break-all text-sky-300">{focus.label}</span>
            {focus.sub ? <span className="text-ink-faint"> · {focus.sub}</span> : null}
          </span>
          <span className="mono text-[11px] text-ink-muted">· 命中 {lines.length} 条证据</span>
          <button
            type="button"
            className="btn ml-auto h-7 px-2 text-[11px]"
            onClick={onClearFocus}
          >
            <X className="h-3 w-3" aria-hidden="true" />
            清除聚焦
          </button>
        </div>
      ) : null}

      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 border-b border-line px-4 py-2">
        <span className="eyebrow">高亮图例</span>
        {HIGHLIGHT_LEGEND.map((kind) => (
          <span key={kind} className="flex items-center gap-1.5 text-[11px] text-ink-muted">
            <span
              className={cx('h-2 w-2 flex-none rounded-[2px]', HIGHLIGHT_STYLES[kind].dot)}
              aria-hidden="true"
            />
            {HIGHLIGHT_STYLES[kind].label}
          </span>
        ))}
        <span className="mono ml-auto text-[11px] text-ink-faint">
          显示 {lines.length} / 共 {total} 条
        </span>
      </div>

      {lines.length === 0 ? (
        <div className="px-4 py-10 text-center">
          <p className="text-[13px] text-ink-muted">
            {focus ? '该聚焦对象没有关联到原始日志行' : '该事件暂无原始日志证据'}
          </p>
          {focus ? (
            <button type="button" className="btn mt-3" onClick={onClearFocus}>
              <X className="h-3.5 w-3.5" aria-hidden="true" />
              清除聚焦并显示全部
            </button>
          ) : null}
        </div>
      ) : (
        <ul className="max-h-[540px] divide-y divide-line/70 overflow-y-auto">
          {lines.map((line) => (
            <EvidenceRow
              key={`${line.alert_id ?? 'none'}:${line.event_id}`}
              line={line}
              focused={focus !== null}
            />
          ))}
        </ul>
      )}
    </section>
  );
}

/* ------------------------------------------------------------------ */
/* 右栏：AI / 模板研判面板                                              */
/* ------------------------------------------------------------------ */

interface AnalysisPanelProps {
  markdown: string | null;
  source: AnalysisSource | null;
  model: string | null;
  degradedReason: string | null;
  generatedAt: string | null;
  analyzing: boolean;
  error: string | null;
  llm: LlmCapability | null;
  onAnalyze: () => void;
  onOpenLlmConfig: () => void;
}

function AnalysisPanel({
  markdown,
  source,
  model,
  degradedReason,
  generatedAt,
  analyzing,
  error,
  llm,
  onAnalyze,
  onOpenLlmConfig,
}: AnalysisPanelProps) {
  const llmHint = llm
    ? llm.status === 'connected'
      ? `当前 LLM：已连接（${llm.model}）`
      : llm.status === 'degraded'
        ? `当前 LLM：降级（${llm.model}），可能回退为本地模板`
        : '当前 LLM：未配置，将直接使用本地模板兜底'
    : '';

  return (
    <section className="panel" aria-label="AI 与模板研判">
      <div className="panel-head">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="panel-title">AI / 模板研判</h3>
            <AnalysisSourceBadge source={source} />
            {model ? (
              <span className="chip" title="生成该研判的模型">
                {model}
              </span>
            ) : null}
          </div>
          <p className="panel-note">
            四段结构化报告：定性定级 / 链路复盘 / 影响评估 / 处置建议。{llmHint}
          </p>
        </div>
        <div className="flex shrink-0 flex-wrap items-center gap-1.5">
          <button
            type="button"
            className="btn"
            onClick={onOpenLlmConfig}
            title="自定义 OpenAI 兼容模型、Base URL 与 API Key"
          >
            <SlidersHorizontal className="h-3.5 w-3.5" aria-hidden="true" />
            配置模型
          </button>
          <button
            type="button"
            className="btn btn-primary"
            onClick={onAnalyze}
            disabled={analyzing}
          >
            {analyzing ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
            ) : (
              <Sparkles className="h-3.5 w-3.5" aria-hidden="true" />
            )}
            {analyzing ? '研判生成中…' : markdown ? '重新研判' : '一键智能研判'}
          </button>
        </div>
      </div>

      {degradedReason ? (
        <div className="flex items-start gap-2 border-b border-caution/25 bg-caution/5 px-4 py-2 text-[11px] leading-relaxed text-amber-200/90">
          <AlertTriangle className="mt-0.5 h-3.5 w-3.5 flex-none text-caution" aria-hidden="true" />
          <span>降级原因：{degradedReason}</span>
        </div>
      ) : null}
      {error ? (
        <div className="border-b border-security-critical/25 bg-security-critical/5 px-4 py-2 text-[11px] leading-relaxed text-rose-300">
          研判请求失败：{error}
        </div>
      ) : null}

      <div className="px-4 py-3">
        {analyzing ? (
          <div className="flex items-center gap-2 py-6 text-[12px] text-ink-muted">
            <Loader2 className="h-3.5 w-3.5 animate-spin text-info" aria-hidden="true" />
            正在生成研判报告（优先调用 OpenAI 兼容接口，不可用时自动降级为本地模板）…
          </div>
        ) : markdown ? (
          <MarkdownPanel markdown={markdown} />
        ) : (
          <div className="py-6 text-center">
            <p className="text-[13px] text-ink-muted">该事件尚未生成研判报告</p>
            <p className="mx-auto mt-1 max-w-md text-[11px] leading-relaxed text-ink-faint">
              点击右上角「一键智能研判」，后端优先调用 OpenAI 兼容接口；无 Key、不可达或超时时自动降级为本地模板研判。
            </p>
          </div>
        )}
      </div>

      {generatedAt ? (
        <div className="mono border-t border-line px-4 py-2 text-[11px] text-ink-faint">
          生成时间 {formatUtcFull(generatedAt)} UTC
        </div>
      ) : null}
    </section>
  );
}

/* ------------------------------------------------------------------ */
/* 右栏：未选中 / 空态                                                  */
/* ------------------------------------------------------------------ */

interface InvestigationPlaceholderProps {
  kind: EmptyKind | 'idle';
  batch: BatchSummary | null;
  error: string | null;
  hasActiveFilters: boolean;
  onResetFilters: () => void;
  onRetry: () => void;
  onExport: (format: ReportFormat) => void;
}

function InvestigationPlaceholder({
  kind,
  batch,
  error,
  hasActiveFilters,
  onResetFilters,
  onRetry,
  onExport,
}: InvestigationPlaceholderProps) {
  if (kind === 'baseline') {
    return (
      <section className="panel flex flex-col items-center justify-center gap-3 px-6 py-14 text-center">
        <span className="flex h-10 w-10 items-center justify-center rounded-full border border-baseline/40 bg-baseline/10">
          <ShieldCheck className="h-5 w-5 text-baseline" aria-hidden="true" />
        </span>
        <h2 className="text-[15px] font-semibold text-emerald-300">零高危事件 · 基线洁净</h2>
        <p className="max-w-md text-[12px] leading-relaxed text-ink-muted">
          {batch
            ? `批次「${batch.name}」共解析 ${batch.total_events} 条日志，触发告警 ${batch.total_alerts} 条，未关联出任何安全威胁或隐私侵犯事件。`
            : '该批次未关联出任何安全威胁或隐私侵犯事件。'}
        </p>
        <p className="max-w-md text-[11px] leading-relaxed text-ink-faint">
          可导出批次审计报告留档，或切换到其他批次继续调查。
          {hasActiveFilters ? '当前筛选条件已生效，结果同样为空。' : ''}
        </p>
        <div className="flex flex-wrap items-center justify-center gap-2">
          <button type="button" className="btn" onClick={() => onExport('markdown')}>
            <FileText className="h-3.5 w-3.5" aria-hidden="true" />
            导出批次报告 .md
          </button>
          <button type="button" className="btn" onClick={() => onExport('html')}>
            <FileCode2 className="h-3.5 w-3.5" aria-hidden="true" />
            导出批次报告 .html
          </button>
          <Link className="btn" to="/ingest">
            前往日志接入与回放
          </Link>
        </div>
      </section>
    );
  }

  if (kind === 'running') {
    return (
      <section className="panel flex flex-col items-center justify-center gap-3 px-6 py-14 text-center">
        <Loader2 className="h-5 w-5 animate-spin text-info" aria-hidden="true" />
        <h2 className="text-[14px] font-medium text-ink">批次仍在回放分析中</h2>
        <p className="max-w-md text-[12px] leading-relaxed text-ink-muted">
          解析、检测与跨日志关联完成后，事件会通过 SSE 实时推送，本页列表与详情会自动刷新。
        </p>
      </section>
    );
  }

  if (kind === 'error') {
    return (
      <section className="panel flex flex-col items-center justify-center gap-3 px-6 py-14 text-center">
        <AlertTriangle className="h-5 w-5 text-security-critical" aria-hidden="true" />
        <h2 className="text-[14px] font-medium text-ink">事件列表加载失败</h2>
        <p className="max-w-md break-words text-[12px] leading-relaxed text-ink-muted">{error}</p>
        <button type="button" className="btn" onClick={onRetry}>
          <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
          重试
        </button>
      </section>
    );
  }

  if (kind === 'filtered') {
    return (
      <section className="panel flex flex-col items-center justify-center gap-3 px-6 py-14 text-center">
        <h2 className="text-[14px] font-medium text-ink">当前筛选条件下没有事件</h2>
        <p className="max-w-md text-[12px] leading-relaxed text-ink-muted">
          放宽风险域、严重级别或处置状态筛选后即可继续调查。
        </p>
        <button type="button" className="btn" onClick={onResetFilters}>
          <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
          重置筛选
        </button>
      </section>
    );
  }

  if (kind === 'no-data') {
    return (
      <section className="panel flex flex-col items-center justify-center gap-3 px-6 py-14 text-center">
        <h2 className="text-[14px] font-medium text-ink">尚未关联出任何事件</h2>
        <p className="max-w-md text-[12px] leading-relaxed text-ink-muted">
          前往日志接入与回放页启动仿真剧本（或上传真实日志），跨日志关联出的安全与隐私事件会出现在这里。
        </p>
        <Link className="btn btn-primary" to="/ingest">
          前往日志接入与回放
        </Link>
      </section>
    );
  }

  return (
    <section className="panel flex flex-col items-center justify-center gap-2 px-6 py-14 text-center">
      <h2 className="text-[14px] font-medium text-ink">从左侧选择一个事件开始调查</h2>
      <p className="max-w-md text-[12px] leading-relaxed text-ink-muted">
        选中后右侧会展示攻击链时间线、主体-资源关系图谱、原始日志证据与研判报告。
      </p>
    </section>
  );
}

function DetailSkeleton() {
  return (
    <div className="flex flex-col gap-4" aria-busy="true" aria-label="正在加载事件详情">
      <section className="panel px-4 py-4">
        <div className="h-4 w-40 animate-pulse rounded bg-surface-raised" />
        <div className="mt-3 h-5 w-2/3 animate-pulse rounded bg-surface-raised" />
        <div className="mt-4 grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
          {[0, 1, 2, 3].map((index) => (
            <div key={index} className="h-10 animate-pulse rounded bg-surface-raised/70" />
          ))}
        </div>
      </section>
      <section className="panel px-4 py-4">
        <div className="h-4 w-32 animate-pulse rounded bg-surface-raised" />
        <div className="mt-3 h-[380px] animate-pulse rounded bg-surface-raised/60" />
      </section>
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* 页面                                                                 */
/* ------------------------------------------------------------------ */

export function IncidentsPage() {
  const {
    selectedBatchId,
    batches,
    capabilities,
    openLlmConfigModal,
    dataVersion,
    bumpDataVersion,
  } = useSoc();
  const [searchParams, setSearchParams] = useSearchParams();
  /** 选中事件以 URL `?id=` 为唯一真相：深链直达、刷新与前进后退都无需额外同步。 */
  const selectedId = searchParams.get('id');

  const [riskDomain, setRiskDomain] = useState<FilterValue<RiskDomain>>('all');
  const [severity, setSeverity] = useState<FilterValue<Severity>>('all');
  const [status, setStatus] = useState<FilterValue<IncidentStatus>>('all');
  const [page, setPage] = useState(1);
  const [listReloadToken, setListReloadToken] = useState(0);
  const [listState, setListState] = useState<{ key: string; data: IncidentPage } | null>(null);
  const [listFetching, setListFetching] = useState(true);
  const [listError, setListError] = useState<string | null>(null);

  const [detail, setDetail] = useState<IncidentDetail | null>(null);
  const [graph, setGraph] = useState<IncidentGraph | null>(null);
  const [detailFetching, setDetailFetching] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);
  const [graphError, setGraphError] = useState<string | null>(null);
  const [detailReloadToken, setDetailReloadToken] = useState(0);

  const [view, setView] = useState<ViewMode>('overview');
  const [focus, setFocus] = useState<FocusTarget | null>(null);
  const [evidenceSort, setEvidenceSort] = useState<'time' | 'line'>('time');

  const [analysis, setAnalysis] = useState<IncidentAnalysis | null>(null);
  const [analyzing, setAnalyzing] = useState(false);
  const [analysisError, setAnalysisError] = useState<string | null>(null);

  const [statusSaving, setStatusSaving] = useState<IncidentStatus | null>(null);
  const [statusNote, setStatusNote] = useState<{ tone: 'ok' | 'error'; text: string } | null>(null);

  const listRequestRef = useRef(0);
  const detailRequestRef = useRef(0);
  /** 初始深链 ID：详情返回前不允许自动选中列表首项，避免覆盖深链目标。 */
  const deepLinkRef = useRef<string | null>(selectedId);
  /** 已完成「选中项是否仍在列表内」校验的列表键，避免 SSE 刷新时反复改写选中项。 */
  const validatedKeyRef = useRef<string | null>(null);
  const detailPaneRef = useRef<HTMLDivElement | null>(null);
  const evidencePanelRef = useRef<HTMLDivElement | null>(null);

  const selectedBatch = useMemo(
    () => batches.find((batch) => batch.batch_id === selectedBatchId) ?? null,
    [batches, selectedBatchId],
  );

  /** 正常基线批次：名称命中基线语义，或已完成且零告警（真实字段推导，不写死批次 ID）。 */
  const isBaselineBatch = useMemo(() => {
    if (!selectedBatch || selectedBatch.status !== 'completed') return false;
    if (/基线|baseline|零误报/i.test(selectedBatch.name)) return true;
    return selectedBatch.total_alerts === 0 && selectedBatch.total_events > 0;
  }, [selectedBatch]);

  const hasActiveFilters = riskDomain !== 'all' || severity !== 'all' || status !== 'all';
  const listKey = `${selectedBatchId ?? '*'}|${riskDomain}|${severity}|${status}|${page}`;
  const list = listState?.key === listKey ? listState.data : null;

  const resetFilters = useCallback(() => {
    setRiskDomain('all');
    setSeverity('all');
    setStatus('all');
  }, []);

  const selectIncident = useCallback(
    (incidentId: string | null) => {
      const next = new URLSearchParams(searchParams);
      if (incidentId) next.set('id', incidentId);
      else next.delete('id');
      setSearchParams(next, { replace: true });
      // 小屏为上下排布：选中后把调查工作台滚入视口，避免用户停留在列表
      if (
        incidentId &&
        typeof window !== 'undefined' &&
        window.matchMedia('(max-width: 1023px)').matches
      ) {
        window.requestAnimationFrame(() => {
          detailPaneRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
        });
      }
    },
    [searchParams, setSearchParams],
  );

  /* 筛选或批次变化时回到第 1 页 */
  useEffect(() => {
    setPage(1);
  }, [selectedBatchId, riskDomain, severity, status]);

  /* 事件列表：随筛选、分页与 SSE dataVersion 自动刷新 */
  useEffect(() => {
    const requestId = ++listRequestRef.current;
    let cancelled = false;
    setListFetching(true);
    void (async () => {
      try {
        const data = await listIncidents({
          batch_id: selectedBatchId ?? undefined,
          risk_domain: riskDomain === 'all' ? undefined : riskDomain,
          severity: severity === 'all' ? undefined : severity,
          status: status === 'all' ? undefined : status,
          page,
          page_size: PAGE_SIZE,
        });
        if (cancelled || requestId !== listRequestRef.current) return;
        setListState({ key: listKey, data });
        setListError(null);
        if (data.items.length === 0 && page > 1) setPage(1);
      } catch (error) {
        if (cancelled || requestId !== listRequestRef.current) return;
        setListState({ key: listKey, data: { items: [], total: 0, page, page_size: PAGE_SIZE } });
        setListError(errorMessage(error));
      } finally {
        if (!cancelled && requestId === listRequestRef.current) setListFetching(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [selectedBatchId, riskDomain, severity, status, page, listKey, dataVersion, listReloadToken]);

  /* 选中项校验：筛选 / 批次 / 翻页后若当前事件不在列表内，自动选中首项或清空残留详情 */
  useEffect(() => {
    if (!list) return;
    if (validatedKeyRef.current === listKey) return;
    validatedKeyRef.current = listKey;
    if (list.items.length === 0) {
      if (selectedId && !(deepLinkRef.current && deepLinkRef.current === selectedId)) {
        selectIncident(null);
      }
      return;
    }
    if (selectedId && list.items.some((item) => item.incident_id === selectedId)) return;
    if (deepLinkRef.current && deepLinkRef.current === selectedId) return;
    selectIncident(list.items[0].incident_id);
  }, [list, listKey, selectedId, selectIncident]);

  /* 切换事件时重置调查态（联动焦点 / 研判结果 / 视图分区 / 状态提示） */
  useEffect(() => {
    setFocus(null);
    setAnalysis(null);
    setAnalysisError(null);
    setStatusNote(null);
    setView('overview');
  }, [selectedId]);

  /* 事件详情 + 关系图谱：并行请求，随 dataVersion 平滑刷新（不清空当前数据，避免闪烁） */
  useEffect(() => {
    if (!selectedId) {
      setDetail(null);
      setGraph(null);
      setDetailError(null);
      setGraphError(null);
      setDetailFetching(false);
      return;
    }
    const requestId = ++detailRequestRef.current;
    let cancelled = false;
    setDetailFetching(true);
    setDetailError(null);
    setGraphError(null);

    void (async () => {
      const [detailResult, graphResult] = await Promise.allSettled([
        getIncidentDetail(selectedId),
        getIncidentGraph(selectedId),
      ]);
      if (cancelled || requestId !== detailRequestRef.current) return;
      if (detailResult.status === 'fulfilled') {
        setDetail(detailResult.value);
      } else {
        setDetail(null);
        setDetailError(errorMessage(detailResult.reason));
      }
      if (graphResult.status === 'fulfilled') {
        setGraph(graphResult.value);
      } else {
        setGraph(null);
        setGraphError(errorMessage(graphResult.reason));
      }
      if (deepLinkRef.current === selectedId) deepLinkRef.current = null;
      setDetailFetching(false);
    })();

    return () => {
      cancelled = true;
    };
  }, [selectedId, dataVersion, detailReloadToken]);

  /* 渲染层二次校验：切换事件的瞬间不展示上一个事件的数据 */
  const activeDetail = detail && detail.incident_id === selectedId ? detail : null;
  const activeGraph = graph && graph.incident_id === selectedId ? graph : null;
  const activeAnalysis = analysis && analysis.incident_id === selectedId ? analysis : null;

  /* 联动焦点 → 命中的原始事件 ID 集合（始终从最新详情 / 图谱推导，SSE 刷新后依然有效） */
  const activeFocus = useMemo<ActiveFocus | null>(() => {
    if (!focus || !activeDetail) return null;
    if (focus.kind === 'step') {
      const step = activeDetail.timeline.find((item) => item.alert_id === focus.id);
      if (!step) return null;
      const stage = step.stage ? (STAGE_LABELS[step.stage] ?? step.stage) : '未分类阶段';
      return {
        kind: 'step',
        id: step.alert_id,
        label: step.title,
        sub: `${stage} · ${step.rule_id}`,
        eventIds: step.event_ids,
      };
    }
    const node = activeGraph?.nodes.find((item) => item.id === focus.id);
    if (!node) return null;
    return {
      kind: 'node',
      id: node.id,
      label: node.name,
      sub: NODE_CATEGORY_LABELS[node.category] ?? node.category,
      eventIds: node.event_ids,
    };
  }, [focus, activeDetail, activeGraph]);

  const evidence = activeDetail?.evidence ?? [];
  const visibleEvidence = useMemo(() => {
    const filtered = activeFocus
      ? evidence.filter((line) => activeFocus.eventIds.includes(line.event_id))
      : evidence;
    // 多条规则同时命中同一原始日志行时（如 SEC-003 与 PRIV-002 同命中 sudo /etc/shadow），按 event_id 去重合并高亮
    const dedupMap = new Map<string, EvidenceLine>();
    for (const line of filtered) {
      const existing = dedupMap.get(line.event_id);
      if (!existing) {
        dedupMap.set(line.event_id, line);
      } else {
        const mergedHighlights = Array.from(new Set([...existing.highlights, ...line.highlights]));
        dedupMap.set(line.event_id, { ...existing, highlights: mergedHighlights });
      }
    }
    const base = Array.from(dedupMap.values());
    if (evidenceSort === 'time') return base;
    return [...base].sort(
      (a, b) => a.line_number - b.line_number || a.timestamp.localeCompare(b.timestamp),
    );
  }, [evidence, activeFocus, evidenceSort]);

  /* 处置状态即时流转：持久化到后端并刷新列表 */
  const handleStatusChange = useCallback(
    async (next: IncidentStatus) => {
      if (!activeDetail || next === activeDetail.status || statusSaving) return;
      setStatusSaving(next);
      setStatusNote(null);
      try {
        const updated = await updateIncidentStatus(activeDetail.incident_id, { status: next });
        setDetail((previous) =>
          previous && previous.incident_id === updated.incident_id
            ? { ...previous, ...updated }
            : previous,
        );
        setStatusNote({
          tone: 'ok',
          text: `已流转为「${INCIDENT_STATUS_LABELS[updated.status]}」并持久化`,
        });
        bumpDataVersion();
      } catch (error) {
        setStatusNote({ tone: 'error', text: `状态更新失败：${errorMessage(error)}` });
      } finally {
        setStatusSaving(null);
      }
    },
    [activeDetail, statusSaving, bumpDataVersion],
  );

  /* 一键智能研判：LLM 优先，失败由后端自动降级为本地模板 */
  const handleAnalyze = useCallback(async () => {
    if (!activeDetail || analyzing) return;
    setAnalyzing(true);
    setAnalysisError(null);
    try {
      const result = await analyzeIncident(activeDetail.incident_id);
      setAnalysis(result);
      setDetail((previous) =>
        previous && previous.incident_id === result.incident_id
          ? {
              ...previous,
              analysis_source: result.analysis_source,
              analysis_markdown: result.markdown,
            }
          : previous,
      );
      bumpDataVersion();
    } catch (error) {
      setAnalysisError(errorMessage(error));
    } finally {
      setAnalyzing(false);
    }
  }, [activeDetail, analyzing, bumpDataVersion]);

  const handleExportBatch = useCallback(
    (format: ReportFormat) => {
      triggerDownload(getReportExportUrl({ format, batch_id: selectedBatchId ?? undefined }));
    },
    [selectedBatchId],
  );

  const handleExportIncident = useCallback(
    (format: ReportFormat) => {
      if (!activeDetail) return;
      triggerDownload(getReportExportUrl({ format, incident_id: activeDetail.incident_id }));
    },
    [activeDetail],
  );

  /* 双向证据联动：点击时间线步骤 / 图谱节点 → 证据区筛选并滚动到可见位置 */
  const applyFocus = useCallback((next: FocusTarget | null) => {
    setFocus(next);
    if (!next) return;
    window.requestAnimationFrame(() => {
      evidencePanelRef.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    });
  }, []);

  const handleSelectStep = useCallback(
    (step: AttackChainStep) => {
      // 再次点击同一步骤视为取消聚焦
      if (focus?.kind === 'step' && focus.id === step.alert_id) {
        applyFocus(null);
        return;
      }
      applyFocus({ kind: 'step', id: step.alert_id });
    },
    [focus, applyFocus],
  );

  const handleSelectNode = useCallback(
    (node: GraphNode | null) => {
      // IncidentGraphView 内部已处理「再次点击取消选中」与「点击空白取消」，这里只负责落地焦点
      applyFocus(node ? { kind: 'node', id: node.id } : null);
    },
    [applyFocus],
  );

  const emptyKind: EmptyKind | null = (() => {
    if (listError && (!list || list.items.length === 0)) return 'error';
    if (!list || list.items.length > 0) return null;
    if (selectedBatch && (selectedBatch.status === 'running' || selectedBatch.status === 'pending')) {
      return 'running';
    }
    if (isBaselineBatch) return 'baseline';
    if (hasActiveFilters) return 'filtered';
    return 'no-data';
  })();

  const showChain = view === 'overview' || view === 'chain';
  const showEvidence = view !== 'analysis';
  const showAnalysis = view === 'overview' || view === 'analysis';

  const analysisMarkdown = activeAnalysis?.markdown ?? activeDetail?.analysis_markdown ?? null;
  const analysisSource = activeAnalysis?.analysis_source ?? activeDetail?.analysis_source ?? null;

  const detailPane = (() => {
    if (activeDetail) {
      return (
        <>
          <IncidentHeader
            detail={activeDetail}
            statusSaving={statusSaving}
            statusNote={statusNote}
            onChangeStatus={handleStatusChange}
            onExport={handleExportIncident}
            syncing={detailFetching}
          />

          {/* 调查视图分区切换：默认「全景」，首屏即链路与图谱 */}
          <nav
            className="flex flex-wrap items-center gap-1 border-b border-line px-1"
            aria-label="调查视图分区"
          >
            {VIEW_TABS.map((tab) => {
              const active = tab.value === view;
              const count =
                tab.value === 'chain'
                  ? activeDetail.timeline.length
                  : tab.value === 'evidence'
                    ? activeDetail.evidence.length
                    : null;
              return (
                <button
                  key={tab.value}
                  type="button"
                  aria-current={active ? 'page' : undefined}
                  onClick={() => setView(tab.value)}
                  className={cx(
                    'relative inline-flex items-center gap-1.5 px-3 py-2 text-[12px] transition-colors',
                    active ? 'text-ink' : 'text-ink-muted hover:text-ink',
                  )}
                >
                  {tab.label}
                  {count !== null ? (
                    <span className="mono text-[11px] text-ink-faint">{count}</span>
                  ) : null}
                  {tab.value === 'analysis' ? (
                    <span
                      className={cx(
                        'h-1.5 w-1.5 rounded-full',
                        analysisMarkdown ? 'bg-info' : 'bg-line-strong',
                      )}
                      title={analysisMarkdown ? '已生成研判报告' : '尚未研判'}
                      aria-hidden="true"
                    />
                  ) : null}
                  {active ? (
                    <span
                      className="absolute inset-x-2 bottom-0 h-[2px] rounded-full bg-info"
                      aria-hidden="true"
                    />
                  ) : null}
                </button>
              );
            })}
          </nav>

          {showChain ? (
            <ChainGraphSection
              detail={activeDetail}
              graph={activeGraph}
              graphLoading={detailFetching && !activeGraph}
              graphError={graphError}
              activeAlertId={activeFocus?.kind === 'step' ? activeFocus.id : null}
              selectedNodeId={activeFocus?.kind === 'node' ? activeFocus.id : null}
              onSelectStep={handleSelectStep}
              onSelectNode={handleSelectNode}
            />
          ) : null}

          {showEvidence ? (
            <EvidencePanel
              panelRef={evidencePanelRef}
              total={evidence.length}
              lines={visibleEvidence}
              focus={activeFocus}
              sort={evidenceSort}
              onSortChange={setEvidenceSort}
              onClearFocus={() => applyFocus(null)}
            />
          ) : null}

          {showAnalysis ? (
            <AnalysisPanel
              markdown={analysisMarkdown}
              source={analysisSource}
              model={activeAnalysis?.model ?? null}
              degradedReason={activeAnalysis?.degraded_reason ?? null}
              generatedAt={activeAnalysis?.generated_at ?? null}
              analyzing={analyzing}
              error={analysisError}
              llm={capabilities?.llm ?? null}
              onAnalyze={handleAnalyze}
              onOpenLlmConfig={openLlmConfigModal}
            />
          ) : null}
        </>
      );
    }

    if (selectedId && detailFetching) return <DetailSkeleton />;

    if (selectedId && detailError) {
      return (
        <section className="panel flex flex-col items-center justify-center gap-3 px-6 py-14 text-center">
          <AlertTriangle className="h-5 w-5 text-security-critical" aria-hidden="true" />
          <h2 className="text-[14px] font-medium text-ink">事件详情加载失败</h2>
          <p className="max-w-md break-words text-[12px] leading-relaxed text-ink-muted">
            {detailError}
          </p>
          <div className="flex flex-wrap items-center justify-center gap-2">
            <button
              type="button"
              className="btn"
              onClick={() => setDetailReloadToken((token) => token + 1)}
            >
              <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
              重试
            </button>
            <button type="button" className="btn" onClick={() => selectIncident(null)}>
              返回事件列表
            </button>
          </div>
        </section>
      );
    }

    return (
      <InvestigationPlaceholder
        kind={emptyKind ?? 'idle'}
        batch={selectedBatch}
        error={listError}
        hasActiveFilters={hasActiveFilters}
        onResetFilters={resetFilters}
        onRetry={() => setListReloadToken((token) => token + 1)}
        onExport={handleExportBatch}
      />
    );
  })();

  return (
    <div className="flex flex-col gap-4">
      <FilterToolbar
        riskDomain={riskDomain}
        severity={severity}
        status={status}
        onRiskDomainChange={setRiskDomain}
        onSeverityChange={setSeverity}
        onStatusChange={setStatus}
        hasActiveFilters={hasActiveFilters}
        onResetFilters={resetFilters}
        exportScope={selectedBatch ? selectedBatch.name : '全部批次'}
        onExport={handleExportBatch}
      />

      <div className="grid gap-4 lg:grid-cols-[minmax(280px,315px)_minmax(0,1fr)] lg:items-start">
        <IncidentListPanel
          list={list}
          fetching={listFetching}
          error={listError}
          selectedId={selectedId}
          onSelect={selectIncident}
          page={page}
          onPageChange={setPage}
          emptyKind={emptyKind}
          batch={selectedBatch}
          hasActiveFilters={hasActiveFilters}
          onResetFilters={resetFilters}
          onRetry={() => setListReloadToken((token) => token + 1)}
        />
        <div ref={detailPaneRef} className="flex min-w-0 scroll-mt-20 flex-col gap-4">
          {detailPane}
        </div>
      </div>
    </div>
  );
}
