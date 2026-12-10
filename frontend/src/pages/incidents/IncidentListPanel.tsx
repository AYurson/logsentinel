import { Link } from 'react-router-dom';
import {
  AlertTriangle,
  ArrowUpDown,
  ChevronLeft,
  ChevronRight,
  Loader2,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
} from 'lucide-react';
import {
  AnalysisSourceBadge,
  IncidentStatusBadge,
  RiskDomainBadge,
  SeverityBadge,
} from '../../components/soc/Badges';
import { EmptyState } from '../../components/ui/EmptyState';
import { cx, formatDuration, formatUtcCompact } from '../../lib/format';
import type { BatchSummary, Incident, IncidentPage } from '../../types/api';

export type EmptyKind = 'baseline' | 'running' | 'filtered' | 'no-data' | 'error';
export type IncidentSortMode = 'time' | 'severity';

const PAGE_SIZE = 20;

const SEVERITY_RANK: Record<Incident['severity'], number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

function IncidentCard({
  incident,
  active,
  onSelect,
}: {
  incident: Incident;
  active: boolean;
  onSelect: (incidentId: string) => void;
}) {
  const span = `${formatUtcCompact(incident.first_seen)} → ${formatUtcCompact(incident.last_seen)} · ${formatDuration(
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
            <AnalysisSourceBadge source={incident.analysis_source} compact className="ml-auto" />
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
          <dd className="mono truncate text-ink-muted" title={span}>
            {span}
          </dd>
        </dl>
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
      <EmptyState
        className="px-4 py-10"
        icon={<Loader2 className="h-4 w-4 animate-spin text-info" aria-hidden="true" />}
        title="批次仍在回放分析中"
        description="关联出的事件会通过 SSE 实时推送，列表将自动刷新。"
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
        title="当前筛选条件下没有事件"
        description="可放宽风险域 / 严重级别 / 处置状态筛选后重试。"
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
      title="尚未关联出任何事件"
      description="启动仿真剧本回放或上传日志后，跨日志关联出的事件会出现在这里。"
      action={
        <Link className="btn" to="/ingest">
          日志接入与回放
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
  hasActiveFilters: boolean;
  onResetFilters: () => void;
  onRetry: () => void;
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
  hasActiveFilters,
  onResetFilters,
  onRetry,
}: IncidentListPanelProps) {
  const total = list?.total ?? 0;
  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  const scope = batch ? `批次「${batch.name}」` : '全部批次';

  const items = list
    ? [...list.items].sort((a, b) => {
        if (sortMode === 'severity') {
          const rankDiff = (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0);
          if (rankDiff !== 0) return rankDiff;
        }
        return b.last_seen.localeCompare(a.last_seen);
      })
    : [];

  return (
    <aside
      className="panel flex flex-col lg:sticky lg:top-[calc(var(--header-h,56px)+12px)] lg:max-h-[calc(100vh-var(--header-h,56px)-28px)]"
      aria-label="事件列表"
    >
      <div className="panel-head items-center">
        <div className="min-w-0">
          <h2 className="panel-title">事件列表</h2>
          <p className="panel-note truncate" title={`${scope} · 共 ${total} 起事件`}>
            {scope} · 共 {total} 起
          </p>
        </div>
        <div className="flex shrink-0 items-center gap-1">
          <button
            type="button"
            className="btn h-7 px-2 text-[11px]"
            onClick={() => onSortModeChange(sortMode === 'time' ? 'severity' : 'time')}
            title={sortMode === 'time' ? '当前按最近活动排序，点击切换为危急度优先' : '当前按危急度排序，点击切换为最新活动'}
          >
            <ArrowUpDown className="h-3 w-3" aria-hidden="true" />
            {sortMode === 'time' ? '最新' : '危急'}
          </button>
          <button
            type="button"
            className="btn h-7 px-2 text-[11px]"
            onClick={onRetry}
            disabled={fetching}
            title="手动刷新事件列表"
          >
            <RefreshCw className={cx('h-3 w-3', fetching && 'animate-spin')} aria-hidden="true" />
          </button>
        </div>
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
              {[0, 1, 2, 3, 4].map((index) => (
                <li
                  key={index}
                  className="h-[104px] animate-pulse rounded-md border border-line bg-surface-raised/40"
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
