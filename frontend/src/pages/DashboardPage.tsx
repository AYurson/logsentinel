import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { ArrowRight, Download, Loader2, Play, RefreshCw } from 'lucide-react';
import { getDashboardOverview, listAlerts } from '../api/client';
import { RISK_DOMAIN_LABELS, SeverityBadge } from '../components/soc/Badges';
import { EChartBox } from '../components/soc/EChartBox';
import { useSoc } from '../context/SocContext';
import { downloadReport } from '../lib/export';
import {
  cx,
  describeError,
  formatCount,
  formatUtcClock,
  formatUtcCompact,
  parseUtc,
} from '../lib/format';
import { sourceColorOf } from '../theme/chart';
import type { Alert, DashboardOverview, ReplaySpeed, ReportFormat, RiskDomain } from '../types/api';
import { KpiCard } from './dashboard/KpiCard';
import {
  buildResourceOption,
  buildSourceOption,
  buildTimelineOption,
  toTimelineRows,
} from './dashboard/chartOptions';

const DEMO_SCENARIO_ID = 'scenario_intrusion_privacy';
const DEMO_SPEED: ReplaySpeed = 5;

const REFRESH_DEBOUNCE_MS = 700;
const MIN_REFRESH_GAP_MS = 1_000;
const MAX_REFRESH_WAIT_MS = 2_500;
const ALERT_PAGE_SIZE = 12;
const STREAM_LIMIT = 40;

const PRIMARY_ROW_HEIGHT = 'h-[360px]';
const SECONDARY_ROW_HEIGHT = 'h-[336px]';

const DOMAIN_DOT_CLASS: Record<RiskDomain, string> = {
  security: 'bg-security-critical',
  privacy: 'bg-privacy-sensitive',
  neutral: 'bg-baseline',
};

const DOMAIN_RAIL_CLASS: Record<RiskDomain, string> = {
  security: 'bg-security-critical/80',
  privacy: 'bg-privacy-sensitive/80',
  neutral: 'bg-baseline/80',
};

interface Notice {
  tone: 'info' | 'error';
  text: string;
}

function useDashboardData(batchId: string | null, dataVersion: number) {
  const [overview, setOverview] = useState<DashboardOverview | null>(null);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [alertsTotal, setAlertsTotal] = useState(0);
  const [initialLoading, setInitialLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const requestRef = useRef(0);
  const lastFetchAtRef = useRef(0);
  const lastBatchRef = useRef<string | null | undefined>(undefined);
  const loadedRef = useRef(false);
  const pendingSinceRef = useRef<number | null>(null);

  const load = useCallback(async (target: string | null) => {
    const requestId = ++requestRef.current;
    lastFetchAtRef.current = Date.now();
    setRefreshing(true);
    try {
      const [nextOverview, page] = await Promise.all([
        getDashboardOverview(target),
        listAlerts({ batch_id: target ?? undefined, page: 1, page_size: ALERT_PAGE_SIZE }),
      ]);
      if (requestId !== requestRef.current) return;
      loadedRef.current = true;
      setOverview(nextOverview);
      setAlerts(page.items);
      setAlertsTotal(page.total);
      setError(null);
    } catch (cause) {
      if (requestId !== requestRef.current) return;
      setError(describeError(cause, '态势数据加载失败'));
    } finally {
      if (requestId === requestRef.current) {
        setInitialLoading(false);
        setRefreshing(false);
      }
    }
  }, []);

  useEffect(() => {
    const batchChanged = !loadedRef.current || lastBatchRef.current !== batchId;
    lastBatchRef.current = batchId;

    const now = Date.now();
    if (batchChanged || pendingSinceRef.current === null) pendingSinceRef.current = now;
    const sinceFetch = now - lastFetchAtRef.current;
    let wait = batchChanged ? 0 : Math.max(REFRESH_DEBOUNCE_MS, MIN_REFRESH_GAP_MS - sinceFetch);
    if (!batchChanged && now - pendingSinceRef.current >= MAX_REFRESH_WAIT_MS) wait = 0;

    const timer = window.setTimeout(() => {
      pendingSinceRef.current = null;
      void load(batchId);
    }, wait);
    return () => window.clearTimeout(timer);
  }, [batchId, dataVersion, load]);

  const reload = useCallback(() => {
    void load(batchId);
  }, [batchId, load]);

  return { overview, alerts, alertsTotal, initialLoading, refreshing, error, reload };
}

function LiveTag() {
  return (
    <span
      className="inline-flex items-center gap-1 rounded border border-baseline/40 bg-baseline/10 px-1.5 py-0.5 text-[11px] font-medium leading-none text-fg-baseline"
      title="本次会话经 SSE 实时收到"
    >
      <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-baseline" aria-hidden="true" />
      实时
    </span>
  );
}

export function DashboardPage() {
  const navigate = useNavigate();
  const {
    selectedBatchId,
    setSelectedBatchId,
    batches,
    dataVersion,
    liveAlerts,
    activeReplay,
    startScenarioReplay,
  } = useSoc();

  const { overview, alerts, alertsTotal, initialLoading, refreshing, error, reload } =
    useDashboardData(selectedBatchId, dataVersion);

  const [demoPending, setDemoPending] = useState(false);
  const [exportingFormat, setExportingFormat] = useState<ReportFormat | null>(null);
  const [notice, setNotice] = useState<Notice | null>(null);

  useEffect(() => {
    if (!notice || notice.tone === 'error') return;
    const timer = window.setTimeout(() => setNotice(null), 6_000);
    return () => window.clearTimeout(timer);
  }, [notice]);

  const startDemo = useCallback(async () => {
    setDemoPending(true);
    try {
      const session = await startScenarioReplay(DEMO_SCENARIO_ID, DEMO_SPEED);
      setSelectedBatchId(session.batch_id);
      setNotice({
        tone: 'info',
        text: `已启动 ${DEMO_SPEED}x 演示回放并切换当前批次，规则命中将实时推送至告警流`,
      });
    } catch (cause) {
      setNotice({ tone: 'error', text: describeError(cause, '启动演示回放失败') });
    } finally {
      setDemoPending(false);
    }
  }, [setSelectedBatchId, startScenarioReplay]);

  const handleExport = useCallback(
    async (format: ReportFormat) => {
      setExportingFormat(format);
      setNotice(null);
      try {
        const filename = await downloadReport({
          format,
          batch_id: selectedBatchId ?? undefined,
        });
        setNotice({ tone: 'info', text: `已导出审计报告：${filename}` });
      } catch (cause) {
        setNotice({ tone: 'error', text: describeError(cause, '审计报告导出失败') });
      } finally {
        setExportingFormat(null);
      }
    },
    [selectedBatchId],
  );

  const replayActive =
    activeReplay != null && (activeReplay.status === 'running' || activeReplay.status === 'paused');

  const scope = useMemo(() => {
    const batch = batches.find((item) => item.batch_id === selectedBatchId) ?? null;
    if (!selectedBatchId) {
      return {
        label: '全局汇总',
        detail: `${batches.length} 个批次`,
        title: '统计全部历史批次',
      };
    }
    if (!batch) {
      return {
        label: `批次 ${selectedBatchId.slice(0, 8)}`,
        detail: '批次同步中',
        title: selectedBatchId,
      };
    }
    return {
      label: batch.name,
      detail: `${batch.batch_id.slice(0, 8)} · 事件 ${formatCount(batch.total_events)} · 告警 ${formatCount(batch.total_alerts)}`,
      title: `${batch.name}（${batch.batch_id}）`,
    };
  }, [batches, selectedBatchId]);

  const hasData = overview != null && overview.total_events > 0;

  const scopedLiveAlerts = useMemo(
    () => liveAlerts.filter((alert) => !selectedBatchId || alert.batch_id === selectedBatchId),
    [liveAlerts, selectedBatchId],
  );

  const scopedLiveIds = useMemo(
    () => new Set(scopedLiveAlerts.map((alert) => alert.alert_id)),
    [scopedLiveAlerts],
  );

  const stream = useMemo(() => {
    const merged = [
      ...scopedLiveAlerts,
      ...alerts.filter((alert) => !scopedLiveIds.has(alert.alert_id)),
    ];
    return merged
      .sort((a, b) => (parseUtc(b.first_seen)?.getTime() ?? 0) - (parseUtc(a.first_seen)?.getTime() ?? 0))
      .slice(0, STREAM_LIMIT);
  }, [alerts, scopedLiveAlerts, scopedLiveIds]);

  const liveCount = stream.filter((alert) => scopedLiveIds.has(alert.alert_id)).length;

  const timelineRows = useMemo(() => toTimelineRows(overview?.timeline ?? []), [overview]);
  const timelineOption = useMemo(() => buildTimelineOption(timelineRows), [timelineRows]);
  const resourceOption = useMemo(
    () => buildResourceOption(overview?.top_sensitive_resources ?? []),
    [overview],
  );
  const sourceOption = useMemo(
    () => buildSourceOption(overview?.source_distribution ?? [], overview?.total_events ?? 0),
    [overview],
  );

  const score = overview?.security_score ?? 0;
  const scoreMeta =
    score >= 85
      ? {
          label: '良好',
          bar: 'bg-baseline',
          chip: 'border-baseline/40 bg-baseline/10 text-fg-baseline',
          value: 'text-baseline',
        }
      : score >= 60
        ? {
            label: '需关注',
            bar: 'bg-caution',
            chip: 'border-caution/40 bg-caution/10 text-fg-caution',
            value: 'text-caution',
          }
        : {
            label: '危急',
            bar: 'bg-security-critical',
            chip: 'border-security-critical/40 bg-security-critical/10 text-fg-critical',
            value: 'text-security-critical',
          };

  const securityAlerts = overview?.security_alerts ?? 0;
  const privacyAlerts = overview?.privacy_alerts ?? 0;
  const highSeverity = overview?.high_severity_incidents ?? 0;
  const alertTotal = securityAlerts + privacyAlerts;

  return (
    <div className="space-y-3">
      <section className="panel">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-2 px-4 py-2.5">
          <div className="flex min-w-0 items-center gap-2">
            <span className="text-[11px] font-medium text-ink-faint">统计口径</span>
            <span className="truncate text-[13px] font-medium text-ink" title={scope.title}>
              {scope.label}
            </span>
            <span className="mono hidden text-[11px] text-ink-faint md:inline">{scope.detail}</span>
            {selectedBatchId ? (
              <button
                type="button"
                onClick={() => setSelectedBatchId(null)}
                className="shrink-0 text-[11px] text-info hover:underline"
              >
                切回全局
              </button>
            ) : null}
          </div>

          <div className="flex flex-wrap items-center gap-2 sm:ml-auto">
            {refreshing ? (
              <span className="mono flex items-center gap-1 text-[11px] text-ink-faint">
                <RefreshCw className="h-3 w-3 animate-spin" aria-hidden="true" />
                同步中
              </span>
            ) : null}
            {overview ? (
              <span className="mono hidden text-[11px] text-ink-faint xl:inline">
                更新于 {formatUtcClock(overview.generated_at)} UTC
              </span>
            ) : null}

            {!replayActive ? (
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => void startDemo()}
                disabled={demoPending}
              >
                <Play className="h-3.5 w-3.5" aria-hidden="true" />
                {demoPending ? '正在启动…' : '启动演示回放'}
              </button>
            ) : null}

            <Link to="/ingest" className="btn">
              日志接入与回放
            </Link>

            {hasData ? (
              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  className="btn"
                  disabled={exportingFormat !== null}
                  onClick={() => void handleExport('markdown')}
                  title="导出当前口径的 Markdown 审计报告"
                >
                  {exportingFormat === 'markdown' ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                  ) : (
                    <Download className="h-3.5 w-3.5" aria-hidden="true" />
                  )}
                  {exportingFormat === 'markdown' ? '导出中…' : 'Markdown'}
                </button>
                <button
                  type="button"
                  className="btn"
                  disabled={exportingFormat !== null}
                  onClick={() => void handleExport('html')}
                  title="导出当前口径的 HTML 审计报告"
                >
                  {exportingFormat === 'html' ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                  ) : null}
                  {exportingFormat === 'html' ? '导出中…' : 'HTML'}
                </button>
              </div>
            ) : null}
          </div>
        </div>

        {notice || error ? (
          <div
            role={notice?.tone === 'error' || error ? 'alert' : 'status'}
            aria-live="polite"
            className={cx(
              'flex flex-wrap items-center gap-2 border-t border-line px-4 py-2 text-[11px]',
              notice?.tone === 'error' || error ? 'text-fg-critical' : 'text-ink-muted',
            )}
          >
            <span
              className={cx(
                'h-1.5 w-1.5 shrink-0 rounded-full',
                notice?.tone === 'error' || error ? 'bg-security-critical' : 'bg-info',
              )}
              aria-hidden="true"
            />
            <span className="min-w-0 flex-1">
              {error ? `态势数据加载失败：${error}` : notice?.text}
            </span>
            {error ? (
              <button type="button" className="btn" onClick={reload}>
                重试
              </button>
            ) : null}
          </div>
        ) : null}
      </section>

      {initialLoading && !overview ? (
        <section className="panel flex items-center justify-center gap-2.5 px-6 py-16">
          <span
            className="h-4 w-4 animate-spin rounded-full border-2 border-line border-t-info"
            aria-hidden="true"
          />
          <span className="mono text-[11px] text-ink-faint">正在读取态势数据…</span>
        </section>
      ) : !hasData ? (
        <section className="panel px-6 py-14">
          <div className="mx-auto flex max-w-xl flex-col items-center text-center">
            <span className="eyebrow">{replayActive ? '回放进行中' : '尚无分析数据'}</span>
            <h2 className="mt-2 text-[16px] font-medium text-ink">
              {replayActive ? '首批事件落库后自动呈现态势' : '启动一次剧本回放，观察完整检测链路'}
            </h2>
            <p className="mt-2 text-[12px] leading-relaxed text-ink-muted">
              {replayActive
                ? '回放正在按时间流式写入日志，规则命中会经 SSE 实时推送；可前往日志接入与回放查看进度。'
                : '当前统计口径下暂无归一化事件。可直接启动演示回放、上传离线日志或模拟 Android logcat 上报。'}
            </p>
            <div className="mt-5 flex flex-wrap items-center justify-center gap-2">
              {replayActive ? (
                <Link to="/ingest" className="btn btn-primary">
                  查看回放进度
                  <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                </Link>
              ) : (
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={() => void startDemo()}
                  disabled={demoPending}
                >
                  <Play className="h-3.5 w-3.5" aria-hidden="true" />
                  {demoPending ? '正在启动…' : '启动演示回放'}
                </button>
              )}
              <Link to="/ingest" className="btn">
                日志接入与回放
                <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
              </Link>
            </div>
            <p className="mono mt-4 text-[11px] text-ink-faint">
              {DEMO_SCENARIO_ID} · {DEMO_SPEED}x 倍速 · SSH 爆破 → 提权 → 隐私窃取
            </p>
          </div>
        </section>
      ) : (
        <>
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <KpiCard
              label="综合安全评分"
              value={formatCount(score)}
              unit="/ 100"
              valueClassName={scoreMeta.value}
              badge={
                <span
                  className={cx(
                    'inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[11px] font-medium leading-none',
                    scoreMeta.chip,
                  )}
                >
                  <span className={cx('h-1.5 w-1.5 rounded-full', scoreMeta.bar)} aria-hidden="true" />
                  {scoreMeta.label}
                </span>
              }
            >
              <div className="h-1.5 w-full overflow-hidden rounded-full bg-surface-raised">
                <div
                  className={cx('h-full rounded-full transition-[width] duration-500', scoreMeta.bar)}
                  style={{ width: `${Math.max(0, Math.min(100, score))}%` }}
                />
              </div>
              <p className="mt-2 text-[11px] text-ink-faint">按告警与高危事件扣分</p>
            </KpiCard>

            <KpiCard
              label="归一化事件总量"
              value={formatCount(overview?.total_events ?? 0)}
              unit="条"
              badge={<span className="chip">{overview?.source_distribution.length ?? 0} 个日志源</span>}
            >
              <ul className="flex flex-wrap gap-x-3 gap-y-1">
                {(overview?.source_distribution ?? []).map((item) => (
                  <li key={item.source_type} className="flex items-center gap-1.5">
                    <span
                      className="h-2 w-2 shrink-0 rounded-sm"
                      style={{ backgroundColor: sourceColorOf(item.source_type) }}
                      aria-hidden="true"
                    />
                    <span className="mono text-[11px] text-ink-muted">{item.source_type}</span>
                    <span className="mono text-[11px] text-ink">{formatCount(item.count)}</span>
                  </li>
                ))}
              </ul>
            </KpiCard>

            <KpiCard
              label="安全威胁告警"
              value={formatCount(securityAlerts)}
              unit="条"
              valueClassName={securityAlerts > 0 ? 'text-security-critical' : 'text-ink'}
              badge={
                <span
                  className={cx(
                    'inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[11px] font-medium leading-none',
                    highSeverity > 0
                      ? 'border-security-high/40 bg-security-high/10 text-fg-high'
                      : 'border-line bg-surface-raised text-ink-faint',
                  )}
                  title="severity 为 high / critical 的事件数量"
                >
                  高危事件 {formatCount(highSeverity)}
                </span>
              }
            >
              <p className="text-[11px] text-ink-faint">爆破登录 · 提权 · 异常进程</p>
            </KpiCard>

            <KpiCard
              label="隐私侵犯告警"
              value={formatCount(privacyAlerts)}
              unit="条"
              valueClassName={privacyAlerts > 0 ? 'text-privacy-sensitive' : 'text-ink'}
              badge={
                <span className="inline-flex items-center gap-1 rounded border border-privacy-magenta/40 bg-privacy-magenta/10 px-1.5 py-0.5 text-[11px] font-medium leading-none text-fg-magenta">
                  行为级采集
                </span>
              }
            >
              <p className="text-[11px] text-ink-faint">凭证 / 文档 / 摄像头读取行为判定</p>
            </KpiCard>
          </div>

          <div className="grid gap-3 xl:grid-cols-12">
            <section className={cx('panel flex min-w-0 flex-col xl:col-span-7', PRIMARY_ROW_HEIGHT)}>
              <div className="panel-head">
                <div className="min-w-0">
                  <h2 className="panel-title">双域风险趋势</h2>
                  <p className="panel-note">
                    {alertTotal > 0
                      ? '按时间桶聚合命中告警数（UTC）'
                      : '当前无告警，按风险事件计数（UTC）'}
                  </p>
                </div>
                <div className="flex shrink-0 items-center gap-3">
                  <span className="flex items-center gap-1.5 text-[11px] text-ink-muted">
                    <span className="h-2 w-2 rounded-full bg-security-critical" aria-hidden="true" />
                    安全威胁
                    <span className="mono text-ink">{formatCount(securityAlerts)}</span>
                  </span>
                  <span className="flex items-center gap-1.5 text-[11px] text-ink-muted">
                    <span className="h-2 w-2 rounded-full bg-privacy-sensitive" aria-hidden="true" />
                    隐私侵犯
                    <span className="mono text-ink">{formatCount(privacyAlerts)}</span>
                  </span>
                </div>
              </div>
              <div className="min-h-0 flex-1 px-2 pb-2">
                <EChartBox
                  option={timelineOption}
                  height="100%"
                  loading={initialLoading}
                  emptyTitle="当前口径没有安全或隐私风险事件"
                  emptyHint="基线批次只有正常运维行为时，规则零命中属于预期结果"
                />
              </div>
            </section>

            <section className={cx('panel flex min-w-0 flex-col xl:col-span-5', PRIMARY_ROW_HEIGHT)}>
              <div className="panel-head">
                <div className="min-w-0">
                  <h2 className="panel-title">实时告警流</h2>
                  <p className="panel-note">
                    SSE 实时 {formatCount(liveCount)} 条 · 当前口径落库 {formatCount(alertsTotal)} 条
                  </p>
                </div>
                <Link to="/incidents" className="shrink-0 text-[11px] text-info hover:underline">
                  全部事件 →
                </Link>
              </div>
              {stream.length === 0 ? (
                <div className="flex min-h-0 flex-1 flex-col items-center justify-center gap-2 px-6 text-center">
                  <p className="text-[12px] text-ink-muted">当前口径暂无告警</p>
                  <p className="text-[11px] leading-relaxed text-ink-faint">
                    启动剧本回放后，规则命中会经 SSE 实时推送到这里
                  </p>
                </div>
              ) : (
                <div className="min-h-0 flex-1 overflow-y-auto">
                  {stream.map((alert) => {
                    const isLive = scopedLiveIds.has(alert.alert_id);
                    return (
                      <Link
                        key={alert.alert_id}
                        to={
                          alert.incident_id
                            ? `/incidents?id=${encodeURIComponent(alert.incident_id)}`
                            : '/incidents'
                        }
                        className="group relative block border-b border-line py-2.5 pl-4 pr-4 transition-colors last:border-b-0 hover:bg-surface-raised/40"
                      >
                        <span
                          aria-hidden="true"
                          className={cx(
                            'absolute bottom-2 left-0 top-2 w-0.5 rounded-r',
                            DOMAIN_RAIL_CLASS[alert.risk_domain] ?? 'bg-line-strong',
                          )}
                        />
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="mono text-[11px] text-ink-faint">
                            {formatUtcCompact(alert.first_seen)}
                          </span>
                          {isLive ? <LiveTag /> : null}
                          <SeverityBadge severity={alert.severity} />
                          <span className="mono ml-auto text-[11px] text-ink-faint">
                            {alert.rule_id}
                            {alert.event_count > 1 ? ` ×${alert.event_count}` : ''}
                          </span>
                        </div>
                        <p className="mt-1.5 text-[12px] font-medium leading-snug text-ink group-hover:text-info">
                          {alert.title}
                        </p>
                        <p
                          className="mono mt-1 truncate text-[11px] text-ink-muted"
                          title={`${alert.actor_summary} → ${alert.target_summary}`}
                        >
                          {alert.actor_summary}
                          <span className="text-ink-faint"> → </span>
                          {alert.target_summary}
                        </p>
                      </Link>
                    );
                  })}
                </div>
              )}
            </section>
          </div>

          <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-12">
            <section
              className={cx('panel flex min-w-0 flex-col xl:col-span-4', SECONDARY_ROW_HEIGHT)}
            >
              <div className="panel-head">
                <div className="min-w-0">
                  <h2 className="panel-title">Top 受访敏感资源</h2>
                  <p className="panel-note">悬停查看完整路径与资源类型</p>
                </div>
                <div className="hidden shrink-0 items-center gap-2.5 text-[11px] text-ink-muted sm:flex">
                  <span className="flex items-center gap-1">
                    <span className="h-2 w-2 rounded-sm bg-security-critical" aria-hidden="true" />
                    安全
                  </span>
                  <span className="flex items-center gap-1">
                    <span className="h-2 w-2 rounded-sm bg-privacy-sensitive" aria-hidden="true" />
                    隐私
                  </span>
                </div>
              </div>
              <div className="min-h-0 flex-1 px-2 pb-2">
                <EChartBox
                  option={resourceOption}
                  height="100%"
                  loading={initialLoading}
                  emptyTitle="当前口径没有受访敏感资源"
                  emptyHint="敏感资源包含非中性风险域事件及文件 / 设备目标"
                />
              </div>
            </section>

            <section
              className={cx('panel flex min-w-0 flex-col xl:col-span-3', SECONDARY_ROW_HEIGHT)}
            >
              <div className="panel-head">
                <div className="min-w-0">
                  <h2 className="panel-title">日志源占比</h2>
                  <p className="panel-note">按归一化事件计数</p>
                </div>
              </div>
              <div className="min-h-0 flex-1 px-3 pb-3">
                <div className="h-[168px]">
                  <EChartBox
                    option={sourceOption}
                    height="100%"
                    loading={initialLoading}
                    emptyTitle="暂无日志源分布"
                  />
                </div>
                <ul className="mt-2 space-y-1.5">
                  {(overview?.source_distribution ?? []).map((item) => (
                    <li key={item.source_type} className="flex items-center gap-2 text-[11px]">
                      <span
                        className="h-2 w-2 shrink-0 rounded-sm"
                        style={{ backgroundColor: sourceColorOf(item.source_type) }}
                        aria-hidden="true"
                      />
                      <span className="mono text-ink-muted">{item.source_type}</span>
                      <span className="mono ml-auto text-ink">{formatCount(item.count)}</span>
                      <span className="mono w-12 text-right text-ink-faint">
                        {(item.ratio * 100).toFixed(1)}%
                      </span>
                    </li>
                  ))}
                </ul>
              </div>
            </section>

            <section
              className={cx(
                'panel flex min-w-0 flex-col md:col-span-2 xl:col-span-5',
                SECONDARY_ROW_HEIGHT,
              )}
            >
              <div className="panel-head">
                <div className="min-w-0">
                  <h2 className="panel-title">Top 攻击源 IP</h2>
                  <p className="panel-note">点击 IP 跳转原始日志检索</p>
                </div>
                <span className="mono shrink-0 text-[11px] text-ink-faint">
                  {(overview?.top_source_ips.length ?? 0) > 0
                    ? `Top ${overview?.top_source_ips.length}`
                    : '—'}
                </span>
              </div>
              {(overview?.top_source_ips.length ?? 0) === 0 ? (
                <div className="flex min-h-0 flex-1 flex-col items-center justify-center gap-2 px-6 text-center">
                  <p className="text-[12px] text-ink-muted">当前口径没有带来源 IP 的事件</p>
                  <p className="text-[11px] leading-relaxed text-ink-faint">
                    仅网络类事件（SSH 登录等）会记录 source_ip
                  </p>
                </div>
              ) : (
                <div className="min-h-0 flex-1 overflow-auto">
                  <table className="w-full border-collapse">
                    <thead>
                      <tr className="border-b border-line">
                        <th className="table-head">攻击源 IP</th>
                        <th className="table-head">风险域</th>
                        <th className="table-head text-right">命中数</th>
                        <th className="table-head text-right">最近出现（UTC）</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(overview?.top_source_ips ?? []).map((item) => (
                        <tr
                          key={item.source_ip}
                          onClick={() => navigate(`/logs?q=${encodeURIComponent(item.source_ip)}`)}
                          className="cursor-pointer border-b border-line transition-colors last:border-b-0 hover:bg-surface-raised/40"
                        >
                          <td className="table-cell-nowrap">
                            <Link
                              to={`/logs?q=${encodeURIComponent(item.source_ip)}`}
                              onClick={(event) => event.stopPropagation()}
                              className="mono text-ink hover:text-info"
                              title={`在原始日志中检索 ${item.source_ip}`}
                            >
                              {item.source_ip}
                            </Link>
                          </td>
                          <td className="table-cell-nowrap">
                            <span className="flex items-center gap-1.5">
                              <span
                                className={cx(
                                  'h-1.5 w-1.5 shrink-0 rounded-full',
                                  DOMAIN_DOT_CLASS[item.risk_domain] ?? 'bg-ink-faint',
                                )}
                                aria-hidden="true"
                              />
                              <span className="text-[11px] text-ink-muted">
                                {RISK_DOMAIN_LABELS[item.risk_domain] ?? item.risk_domain}
                              </span>
                            </span>
                          </td>
                          <td className="table-cell-nowrap mono text-right">{formatCount(item.count)}</td>
                          <td className="table-cell-nowrap mono text-right text-ink-muted">
                            {formatUtcCompact(item.last_seen)}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>
          </div>
        </>
      )}
    </div>
  );
}
