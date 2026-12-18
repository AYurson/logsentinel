import { Link } from 'react-router-dom';
import {
  AlertTriangle,
  ArrowUpDown,
  ChevronLeft,
  ChevronRight,
  Download,
  Loader2,
  PanelLeftClose,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
} from 'lucide-react';
import {
  INCIDENT_STATUS_LABELS,
  IncidentStatusBadge,
  RISK_DOMAIN_LABELS,
  RiskDomainBadge,
  SEVERITY_LABELS,
  SeverityBadge,
} from '../../components/soc/Badges';
import { EmptyState } from '../../components/ui/EmptyState';
import { FilterSelect } from '../../components/ui/FilterSelect';
import { cx } from '../../lib/format';
import {
  RISK_DOMAINS,
  type BatchSummary,
  type Incident,
  type IncidentPage,
  type IncidentStatus,
  type ReportFormat,
  type RiskDomain,
  type Severity,
} from '../../types/api';

const SEVERITIES: readonly Severity[] = ['critical', 'high', 'medium', 'low'];
const INCIDENT_STATUSES: readonly IncidentStatus[] = [
  'open',
  'investigating',
  'confirmed',
  'false_positive',
  'resolved',
];

export type EmptyKind = 'baseline' | 'running' | 'filtered' | 'no-data' | 'error';
export type IncidentSortMode = 'time' | 'severity';
export type FilterValue<T> = T | 'all';

const PAGE_SIZE = 20;

const SEVERITY_RANK: Record<Incident['severity'], number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

export function sortIncidents(items: readonly Incident[], sortMode: IncidentSortMode): Incident[] {
  return [...items].sort((a, b) => {
    if (sortMode === 'severity') {
      const rankDiff = (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0);
      if (rankDiff !== 0) return rankDiff;
    }
    return b.last_seen.localeCompare(a.last_seen);
  });
}

function IncidentCard({
  incident,
  active,
  onSelect,
}: {
  incident: Incident;
  active: boolean;
  onSelect: (incidentId: string) => void;
}) {
  return (
    <li>
      <button
        type="button"
        aria-current={active ? 'true' : undefined}
        onClick={() => onSelect(incident.incident_id)}
        className={cx(
          'group relative block w-full rounded-md border px-3 py-2.5 text-left transition-colors',
          active
            ? 'border-line-strong bg-surface-raised dark:bg-info/[.18]'
            : 'border-line bg-surface dark:bg-transparent hover:border-line-strong hover:bg-surface-raised/50 dark:hover:bg-white/[.06]',
        )}
      >
        <span
          className={cx(
            'absolute bottom-1.5 left-0 top-1.5 w-0.5 dark:w-px rounded-full transition-colors',
            active ? 'bg-info' : 'bg-transparent group-hover:bg-line-strong',
          )}
          aria-hidden="true"
        />
        <span className="flex flex-wrap items-center gap-1.5">
          <SeverityBadge severity={incident.severity} />
          <RiskDomainBadge riskDomain={incident.risk_domain} />
          <IncidentStatusBadge status={incident.status} className="ml-auto" />
        </span>
        <span
          className="mt-1.5 line-clamp-2 block text-[13px] font-medium leading-snug text-ink"
          title={incident.title}
        >
          {incident.title}
        </span>
        <span className="mono mt-1.5 block truncate text-[11px] text-ink-faint">
          {incident.host || '—'} · {incident.stages.length} 阶段 · {incident.alert_count} 告警
        </span>
      </button>
    </li>
  );
}

function ListEmptyState({
  kind,
  batch,
  error,
  hasActiveFilters,
  onResetFilters,
  onRetry,
}: {
  kind: EmptyKind;
  batch: BatchSummary | null;
  error: string | null;
  hasActiveFilters: boolean;
  onResetFilters: () => void;
  onRetry: () => void;
}) {
  if (kind === 'baseline') {
    return (
      <div className="m-2 rounded-md border border-baseline/30 bg-baseline/5 px-3 py-5 text-center">
        <ShieldCheck className="mx-auto h-5 w-5 text-baseline" aria-hidden="true" />
        <p className="mt-2 text-[13px] font-medium text-fg-baseline">零高危事件 · 基线洁净</p>
        <p className="mt-1 text-[11px] leading-relaxed text-ink-muted">
          {batch
            ? `共解析 ${batch.total_events} 条日志，触发告警 ${batch.total_alerts} 条。`
            : '该批次未关联出安全或隐私事件。'}
        </p>
        {hasActiveFilters ? (
          <button type="button" className="btn mt-2" onClick={onResetFilters}>
            <RotateCcw className="h-3 w-3" aria-hidden="true" />
            重置筛选
          </button>
        ) : null}
      </div>
    );
  }
  if (kind === 'running') {
    return (
      <EmptyState
        className="px-4 py-10"
        icon={<Loader2 className="h-4 w-4 animate-spin text-info" aria-hidden="true" />}
        title="回放分析中"
      />
    );
  }
  if (kind === 'error') {
    return (
      <EmptyState
        className="px-4 py-10"
        icon={<AlertTriangle className="h-5 w-5 text-security-critical" aria-hidden="true" />}
        title="事件列表加载失败"
        description={error ?? undefined}
        action={
          <button type="button" className="btn" onClick={onRetry}>
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            重试
          </button>
        }
      />
    );
  }
  if (kind === 'filtered') {
    return (
      <EmptyState
        className="px-4 py-10"
        title="无匹配事件"
        action={
          <button type="button" className="btn" onClick={onResetFilters}>
            <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
            重置筛选
          </button>
        }
      />
    );
  }
  return (
    <EmptyState
      className="px-4 py-10"
      title="暂无关联事件"
      action={
        <Link className="btn" to="/ingest">
          前往日志接入
        </Link>
      }
    />
  );
}

export interface IncidentListPanelProps {
  list: IncidentPage | null;
  fetching: boolean;
  error: string | null;
  selectedId: string | null;
  sortMode: IncidentSortMode;
  onSortModeChange: (mode: IncidentSortMode) => void;
  onSelect: (incidentId: string) => void;
  page: number;
  onPageChange: (page: number) => void;
  emptyKind: EmptyKind | null;
  batch: BatchSummary | null;
  riskDomain: FilterValue<RiskDomain>;
  severity: FilterValue<Severity>;
  status: FilterValue<IncidentStatus>;
  onRiskDomainChange: (value: FilterValue<RiskDomain>) => void;
  onSeverityChange: (value: FilterValue<Severity>) => void;
  onStatusChange: (value: FilterValue<IncidentStatus>) => void;
  hasActiveFilters: boolean;
  onResetFilters: () => void;
  onRetry: () => void;
  exportingFormat: ReportFormat | null;
  onExport: (format: ReportFormat) => void;
  onClose: () => void;
}

export function IncidentListPanel({
  list,
  fetching,
  error,
  selectedId,
  sortMode,
  onSortModeChange,
  onSelect,
  page,
  onPageChange,
  emptyKind,
  batch,
  riskDomain,
  severity,
  status,
  onRiskDomainChange,
  onSeverityChange,
  onStatusChange,
  hasActiveFilters,
  onResetFilters,
  onRetry,
  exportingFormat,
  onExport,
  onClose,
}: IncidentListPanelProps) {
  const total = list?.total ?? 0;
  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  const items = list ? sortIncidents(list.items, sortMode) : [];

  return (
    <aside
      className="glass-overlay panel flex flex-col lg:sticky lg:top-[calc(var(--header-h,56px)+12px)] lg:max-h-[calc(100vh-var(--header-h,56px)-28px)]"
      aria-label="事件列表"
    >
      <div className="panel-head items-center">
        <div className="flex min-w-0 items-center gap-2">
          <h2 className="panel-title">事件列表</h2>
          <span className="mono text-[11px] text-ink-faint">{total}</span>
        </div>
        <div className="flex shrink-0 items-center gap-1">
          <button
            type="button"
            className="btn h-7 px-2 text-[11px]"
            onClick={() => onSortModeChange(sortMode === 'time' ? 'severity' : 'time')}
            title={sortMode === 'time' ? '按最新活动排序，点击切换危急度' : '按危急度排序，点击切换最新活动'}
          >
            <ArrowUpDown className="h-3 w-3" aria-hidden="true" />
            {sortMode === 'time' ? '最新' : '危急'}
          </button>
          <button
            type="button"
            className="btn h-7 px-2 text-[11px]"
            onClick={onRetry}
            disabled={fetching}
            title="刷新"
            aria-label="刷新事件列表"
          >
            <RefreshCw className={cx('h-3 w-3', fetching && 'animate-spin')} aria-hidden="true" />
          </button>
          <button
            type="button"
            className="btn h-7 px-2 text-[11px]"
            onClick={onClose}
            title="收起事件列表"
            aria-label="收起事件列表"
          >
            <PanelLeftClose className="h-3.5 w-3.5" aria-hidden="true" />
            收起
          </button>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2 border-b border-line px-3 py-2">
        <FilterSelect
          label="域"
          value={riskDomain}
          options={[
            { value: 'all', label: '全部' },
            ...RISK_DOMAINS.map((value) => ({ value, label: RISK_DOMAIN_LABELS[value] })),
          ]}
          onChange={(value) => onRiskDomainChange(value as FilterValue<RiskDomain>)}
        />
        <FilterSelect
          label="级别"
          value={severity}
          options={[
            { value: 'all', label: '全部' },
            ...SEVERITIES.map((value) => ({ value, label: SEVERITY_LABELS[value] })),
          ]}
          onChange={(value) => onSeverityChange(value as FilterValue<Severity>)}
        />
        <FilterSelect
          label="状态"
          value={status}
          options={[
            { value: 'all', label: '全部' },
            ...INCIDENT_STATUSES.map((value) => ({
              value,
              label: INCIDENT_STATUS_LABELS[value],
            })),
          ]}
          onChange={(value) => onStatusChange(value as FilterValue<IncidentStatus>)}
        />
        {hasActiveFilters ? (
          <button
            type="button"
            className="btn h-7 px-2 text-[11px]"
            onClick={onResetFilters}
          >
            <RotateCcw className="h-3 w-3" aria-hidden="true" />
            重置
          </button>
        ) : null}
      </div>

      <div className="max-h-[420px] min-h-0 flex-1 overflow-y-auto lg:max-h-none">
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
              {[0, 1, 2, 3].map((index) => (
                <li
                  key={index}
                  className="h-[88px] animate-pulse rounded-md border border-line bg-surface-raised/40"
                />
              ))}
            </ul>
          )
        ) : items.length === 0 ? (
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
            {items.map((incident) => (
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

      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-line px-2.5 py-2">
        <div className="flex items-center gap-1">
          <button
            type="button"
            className="btn h-7 px-2 text-[11px]"
            disabled={exportingFormat !== null}
            onClick={() => onExport('markdown')}
            title="导出当前批次 Markdown 报告"
          >
            <Download className="h-3 w-3" aria-hidden="true" />
            {exportingFormat === 'markdown' ? '…' : 'MD'}
          </button>
          <button
            type="button"
            className="btn h-7 px-2 text-[11px]"
            disabled={exportingFormat !== null}
            onClick={() => onExport('html')}
            title="导出当前批次 HTML 报告"
          >
            <Download className="h-3 w-3" aria-hidden="true" />
            {exportingFormat === 'html' ? '…' : 'HTML'}
          </button>
        </div>

        <div className="flex items-center gap-1">
          <span className="mono mr-1 text-[11px] text-ink-faint">
            {Math.min(page, totalPages)}/{totalPages}
          </span>
          <button
            type="button"
            className="btn h-7 px-1.5 text-[11px]"
            disabled={page <= 1 || fetching}
            onClick={() => onPageChange(page - 1)}
            aria-label="上一页"
          >
            <ChevronLeft className="h-3.5 w-3.5" aria-hidden="true" />
          </button>
          <button
            type="button"
            className="btn h-7 px-1.5 text-[11px]"
            disabled={page >= totalPages || fetching}
            onClick={() => onPageChange(page + 1)}
            aria-label="下一页"
          >
            <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
          </button>
        </div>
      </div>
    </aside>
  );
}
