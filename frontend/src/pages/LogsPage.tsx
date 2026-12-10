import { Fragment, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import {
  AlertTriangle,
  ArrowRight,
  ChevronRight,
  Inbox,
  RefreshCw,
  RotateCcw,
  Search,
  X,
} from 'lucide-react';
import { searchLogs } from '../api/client';
import { RISK_DOMAIN_LABELS, RiskDomainBadge, SourceTypeBadge } from '../components/soc/Badges';
import { FilterSelect } from '../components/ui/FilterSelect';
import { EmptyState } from '../components/ui/EmptyState';
import { useSoc } from '../context/SocContext';
import { useThrottledRefresh } from '../hooks/useThrottledRefresh';
import {
  cx,
  describeError,
  formatCount,
  formatUtcCompact,
  formatUtcFull,
} from '../lib/format';
import type {
  ActionType,
  LogQuery,
  NormalizedEvent,
  OutcomeType,
  RiskDomain,
  SourceType,
} from '../types/api';
import { RISK_DOMAINS, SOURCE_TYPES } from '../types/api';
import { ActorCell, EventDetail, HighlightedText } from './logs/EventDetail';
import { PAGE_SIZES, PaginationBar } from './logs/PaginationBar';

const DEFAULT_PAGE_SIZE = PAGE_SIZES[1];
const KEYWORD_DEBOUNCE_MS = 300;
const REFRESH_THROTTLE_MS = 500;
const COLUMN_COUNT = 9;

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

const ACTION_FILTERS: { value: ActionType; label: string }[] = [
  { value: 'auth_failed', label: ACTION_LABELS.auth_failed },
  { value: 'auth_success', label: ACTION_LABELS.auth_success },
  { value: 'privilege_escalation', label: ACTION_LABELS.privilege_escalation },
  { value: 'process_exec', label: ACTION_LABELS.process_exec },
  { value: 'file_read', label: ACTION_LABELS.file_read },
  { value: 'device_access', label: ACTION_LABELS.device_access },
  { value: 'permission_use', label: ACTION_LABELS.permission_use },
  { value: 'system_event', label: ACTION_LABELS.system_event },
];

const OUTCOME_META: Record<OutcomeType, { dot: string; text: string }> = {
  success: { dot: 'bg-baseline', text: 'text-ink-muted' },
  failure: { dot: 'bg-security-critical', text: 'text-fg-critical' },
  unknown: { dot: 'bg-ink-faint', text: 'text-ink-faint' },
};

function normalizeSourceType(value: string | null): SourceType | '' {
  return value && (SOURCE_TYPES as readonly string[]).includes(value) ? (value as SourceType) : '';
}

function actorSummary(event: NormalizedEvent): string {
  const parts: string[] = [];
  if (event.actor_user) parts.push(event.actor_user);
  if (event.actor_process) {
    parts.push(
      event.actor_pid != null ? `${event.actor_process}[${event.actor_pid}]` : event.actor_process,
    );
  }
  return parts.length > 0 ? parts.join(' · ') : '—';
}

export function LogsPage() {
  const { selectedBatchId, batches, dataVersion } = useSoc();
  const [searchParams, setSearchParams] = useSearchParams();

  const [keyword, setKeyword] = useState(() => searchParams.get('q') ?? '');
  const [committedKeyword, setCommittedKeyword] = useState(() => searchParams.get('q') ?? '');
  const [sourceType, setSourceType] = useState<SourceType | ''>(() =>
    normalizeSourceType(searchParams.get('source_type')),
  );
  const [riskDomain, setRiskDomain] = useState<RiskDomain | ''>('');
  const [action, setAction] = useState<ActionType | ''>('');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState<number>(DEFAULT_PAGE_SIZE);

  const [items, setItems] = useState<NormalizedEvent[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [loadedOnce, setLoadedOnce] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [elapsedMs, setElapsedMs] = useState<number | null>(null);
  const [expandedIds, setExpandedIds] = useState<Set<string>>(() => new Set());
  const { refreshTick, markFetched } = useThrottledRefresh(dataVersion, REFRESH_THROTTLE_MS);

  const requestIdRef = useRef(0);
  const lastUrlWriteRef = useRef<string | null>(null);
  const previousBatchRef = useRef(selectedBatchId);

  const hasActiveFilters =
    committedKeyword.trim() !== '' || sourceType !== '' || riskDomain !== '' || action !== '';

  const selectedBatch = useMemo(
    () => batches.find((batch) => batch.batch_id === selectedBatchId) ?? null,
    [batches, selectedBatchId],
  );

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

  useEffect(() => {
    const next = new URLSearchParams();
    if (committedKeyword) next.set('q', committedKeyword);
    if (sourceType) next.set('source_type', sourceType);
    const serialized = next.toString();
    if (serialized === searchParams.toString()) return;
    lastUrlWriteRef.current = serialized;
    setSearchParams(next, { replace: true });
  }, [committedKeyword, sourceType, searchParams, setSearchParams]);

  useEffect(() => {
    const serialized = searchParams.toString();
    if (lastUrlWriteRef.current === serialized) return;
    const nextKeyword = searchParams.get('q') ?? '';
    const nextSource = normalizeSourceType(searchParams.get('source_type'));
    setKeyword(nextKeyword);
    setCommittedKeyword(nextKeyword);
    setSourceType(nextSource);
    setPage(1);
  }, [searchParams]);

  useEffect(() => {
    if (previousBatchRef.current === selectedBatchId) return;
    previousBatchRef.current = selectedBatchId;
    setPage(1);
  }, [selectedBatchId]);

  const fetchLogs = useCallback(async () => {
    const requestId = ++requestIdRef.current;
    const startedAt = performance.now();
    markFetched();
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

  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  useEffect(() => {
    if (!loadedOnce || total === 0 || page <= totalPages) return;
    setPage(totalPages);
  }, [loadedOnce, total, page, totalPages]);

  const toggleExpand = (eventId: string) => {
    setExpandedIds((previous) => {
      const next = new Set(previous);
      if (next.has(eventId)) next.delete(eventId);
      else next.add(eventId);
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

  const emptyContent = error && !loadedOnce ? (
    <EmptyState
      icon={<Inbox className="h-4 w-4 text-ink-faint" strokeWidth={1.5} aria-hidden="true" />}
      title="未能取回事件数据"
      description="请确认后端服务已启动后重试，检索条件不会丢失。"
      action={
        <button type="button" onClick={() => void fetchLogs()} className="btn">
          <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
          重试
        </button>
      }
    />
  ) : hasActiveFilters ? (
    <EmptyState
      icon={<Inbox className="h-4 w-4 text-ink-faint" strokeWidth={1.5} aria-hidden="true" />}
      title="当前筛选条件下无命中事件"
      description="关键字同时匹配原始日志、目标资源、用户、进程、主机与来源 IP。"
      action={
        <button type="button" onClick={resetFilters} className="btn">
          <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
          重置筛选
        </button>
      }
    />
  ) : (
    <EmptyState
      icon={<Inbox className="h-4 w-4 text-ink-faint" strokeWidth={1.5} aria-hidden="true" />}
      title="暂无归一化事件"
      description="前往日志接入与回放页上传日志或启动内置剧本生成事件。"
      action={
        <Link to="/ingest" className="btn btn-primary">
          日志接入与回放
          <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
        </Link>
      }
    />
  );

  let desktopBody: ReactNode;
  if (showSkeleton) {
    desktopBody = Array.from({ length: 8 }, (_, index) => (
      <tr key={`skeleton-${index}`} className="border-b border-line/40">
        {Array.from({ length: COLUMN_COUNT }, (_, cell) => (
          <td key={cell} className="px-2.5 py-2.5">
            <span
              className={cx(
                'block h-2.5 animate-pulse rounded-sm bg-surface-raised',
                cell === 0 ? 'w-3' : cell === 6 ? 'w-24' : 'w-14',
              )}
            />
          </td>
        ))}
      </tr>
    ));
  } else if (items.length === 0) {
    desktopBody = (
      <tr>
        <td colSpan={COLUMN_COUNT} className="px-4 py-10">
          {emptyContent}
        </td>
      </tr>
    );
  } else {
    desktopBody = items.map((event) => {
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
            <td className="w-8 px-2 py-2 text-center">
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
              className="mono table-cell-nowrap text-[11px] text-ink-muted"
              title={`${formatUtcFull(event.timestamp)} UTC`}
            >
              {formatUtcCompact(event.timestamp)}
            </td>
            <td className="table-cell-nowrap">
              <SourceTypeBadge sourceType={event.source_type} />
            </td>
            <td className="table-cell">
              <span className="mono block truncate text-[12px] text-ink" title={event.host}>
                <HighlightedText text={event.host} keyword={committedKeyword} />
              </span>
            </td>
            <td className="table-cell" title={actorSummary(event)}>
              <ActorCell event={event} keyword={committedKeyword} />
            </td>
            <td
              className="mono table-cell truncate text-[11px] text-ink-muted"
              title={`${event.action} · ${ACTION_LABELS[event.action] ?? event.action}`}
            >
              {event.action}
            </td>
            <td className="table-cell">
              {event.resource_target ? (
                <span className="mono block truncate text-[12px] text-ink" title={event.resource_target}>
                  <HighlightedText text={event.resource_target} keyword={committedKeyword} />
                </span>
              ) : (
                <span className="text-[12px] text-ink-faint">—</span>
              )}
            </td>
            <td className="table-cell-nowrap">
              <span className="inline-flex items-center gap-1.5" title={`结果：${event.outcome}`}>
                <span className={cx('h-1.5 w-1.5 flex-none rounded-full', outcome.dot)} aria-hidden="true" />
                <span className={cx('mono text-[11px]', outcome.text)}>{event.outcome}</span>
              </span>
            </td>
            <td className="table-cell-nowrap">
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
      <section className="panel px-3 py-2.5" aria-label="日志检索条件">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
          <div className="relative min-w-[240px] flex-1">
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
              placeholder="检索原始日志、IP、路径、命令或进程（回车查询）"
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
                label: `${domain} · ${RISK_DOMAIN_LABELS[domain]}`,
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

      <section className="panel flex min-w-0 flex-col" aria-label="归一化事件">
        <header className="panel-head">
          <div className="min-w-0">
            <h2 className="panel-title">归一化事件</h2>
            <p className="panel-note">点击任意行展开原始日志与 metadata 证据</p>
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

        {error && loadedOnce ? (
          <div
            className="flex items-start gap-2 border-b border-line bg-security-critical/5 px-4 py-2.5 text-[12px] text-fg-critical"
            role="alert"
          >
            <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span className="min-w-0 flex-1">检索失败：{error}</span>
            <button type="button" onClick={() => void fetchLogs()} className="btn px-2 py-1">
              重试
            </button>
          </div>
        ) : null}

        {/* 桌面端采用固定比例列宽（table-fixed），在 1270–1440px 无需横向滚动即可展示全部 9 列 */}
        <div className="hidden md:block">
          <table className="w-full table-fixed border-collapse">
            <colgroup>
              <col className="w-8" />
              <col className="w-[116px]" />
              <col className="w-[68px]" />
              <col className="w-[100px]" />
              <col className="w-[156px]" />
              <col className="w-[126px]" />
              <col />
              <col className="w-[74px]" />
              <col className="w-[88px]" />
            </colgroup>
            <thead>
              <tr className="border-b border-line">
                <th scope="col" className="table-head w-8 px-2">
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
            <tbody className="divide-y divide-line/60">{desktopBody}</tbody>
          </table>
        </div>

        {/* 移动端（< 768px）卡片视图：390px 下 0 横向溢出，点击卡片展开完整证据 */}
        <div className="md:hidden">
          {showSkeleton ? (
            <div className="space-y-2 p-3">
              {[0, 1, 2, 3].map((idx) => (
                <div key={idx} className="h-20 animate-pulse rounded-md bg-surface-raised/60" />
              ))}
            </div>
          ) : items.length === 0 ? (
            <div className="px-4 py-10">{emptyContent}</div>
          ) : (
            <ul className="divide-y divide-line">
              {items.map((event) => {
                const expanded = expandedIds.has(event.event_id);
                const outcome = OUTCOME_META[event.outcome] ?? OUTCOME_META.unknown;
                return (
                  <li key={event.event_id}>
                    <button
                      type="button"
                      onClick={() => toggleExpand(event.event_id)}
                      aria-expanded={expanded}
                      className={cx(
                        'block w-full space-y-1.5 px-3 py-2.5 text-left transition-colors',
                        expanded ? 'bg-surface-raised/60' : 'hover:bg-surface-raised/30',
                      )}
                    >
                      <div className="flex flex-wrap items-center gap-1.5">
                        <ChevronRight
                          className={cx(
                            'h-3.5 w-3.5 text-ink-faint transition-transform',
                            expanded && 'rotate-90 text-ink',
                          )}
                          aria-hidden="true"
                        />
                        <span className="mono text-[11px] text-ink-muted">
                          {formatUtcCompact(event.timestamp)}
                        </span>
                        <SourceTypeBadge sourceType={event.source_type} />
                        <RiskDomainBadge riskDomain={event.risk_domain} className="ml-auto" />
                      </div>
                      <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 pl-5 text-[12px]">
                        <span className="mono text-ink">{event.host}</span>
                        <span className="text-ink-faint">·</span>
                        <span className="min-w-0 truncate text-ink-muted">{actorSummary(event)}</span>
                        <span className={cx('mono ml-auto text-[11px]', outcome.text)}>
                          {event.action}
                        </span>
                      </div>
                      {event.resource_target ? (
                        <p className="mono truncate pl-5 text-[11px] text-ink-faint">
                          → {event.resource_target}
                        </p>
                      ) : null}
                    </button>
                    {expanded ? <EventDetail event={event} keyword={committedKeyword} /> : null}
                  </li>
                );
              })}
            </ul>
          )}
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
