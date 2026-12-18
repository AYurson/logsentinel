import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { ChevronRight, Download, Loader2, Play, RefreshCw } from 'lucide-react';
import { getDashboardOverview, listAlerts } from '../api/client';
import { SeverityBadge } from '../components/soc/Badges';
import { EChartBox } from '../components/soc/EChartBox';
import { useSoc } from '../context/SocContext';
import { useTheme } from '../context/ThemeContext';
import { downloadReport } from '../lib/export';
import { cx, describeError, formatCount, parseUtc } from '../lib/format';
import type { Alert, DashboardOverview, ReplaySpeed, ReportFormat, RiskDomain } from '../types/api';
import { KpiCard } from './dashboard/KpiCard';
import { buildTimelineOption, toTimelineRows } from './dashboard/chartOptions';

const DEMO_SCENARIO_ID = 'scenario_intrusion_privacy';
const DEMO_SPEED: ReplaySpeed = 5;

const REFRESH_DEBOUNCE_MS = 700;
const MIN_REFRESH_GAP_MS = 1_000;
const MAX_REFRESH_WAIT_MS = 2_500;
const ALERT_PAGE_SIZE = 16;
const STREAM_LIMIT = 40;

const PRIMARY_ROW_HEIGHT = 'h-[420px]';

const DOMAIN_RAIL_CLASS: Record<RiskDomain, string> = {
  security: 'bg-security-critical',
  privacy: 'bg-privacy-sensitive',
  neutral: 'bg-baseline',
};

function scoreRating(score: number): { label: string; value: string; chip: string; bar: string } {
  if (score < 60) {
    return {
      label: '危急',
      value: 'text-security-critical',
      chip: 'border-security-critical/40 bg-security-critical/10 text-fg-critical',
      bar: 'bg-security-critical',
    };
  }
  if (score < 85) {
    return {
      label: '关注',
      value: 'text-caution',
      chip: 'border-caution/40 bg-caution/10 text-fg-caution',
      bar: 'bg-caution',
    };
  }
  return {
    label: '健康',
    value: 'text-baseline',
    chip: 'border-baseline/40 bg-baseline/10 text-fg-baseline',
    bar: 'bg-baseline',
  };
}

export function DashboardPage() {
  const { theme } = useTheme();
  const {
    selectedBatchId,
    setSelectedBatchId,
    batches,
    activeReplay,
    liveAlerts,
    dataVersion,
    startScenarioReplay,
  } = useSoc();

  const [overview, setOverview] = useState<DashboardOverview | null>(null);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [alertsTotal, setAlertsTotal] = useState(0);
  const [initialLoading, setInitialLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [demoPending, setDemoPending] = useState(false);
  const [exportingFormat, setExportingFormat] = useState<ReportFormat | null>(null);
  const [notice, setNotice] = useState<{ tone: 'info' | 'error'; text: string } | null>(null);

  const requestIdRef = useRef(0);
  const lastFetchAtRef = useRef(0);
  const lastBatchRef = useRef<string | null | undefined>(undefined);
  const pendingSinceRef = useRef<number | null>(null);

  const fetchSnapshot = useCallback(async (batchId: string | null) => {
    const requestId = ++requestIdRef.current;
    lastFetchAtRef.current = Date.now();
    setRefreshing(true);

    try {
      const [overviewData, alertPage] = await Promise.all([
        getDashboardOverview(batchId),
        listAlerts({ batch_id: batchId ?? undefined, page: 1, page_size: ALERT_PAGE_SIZE }),
      ]);
      if (requestId !== requestIdRef.current) return;
      setOverview(overviewData);
      setAlerts(alertPage.items);
      setAlertsTotal(alertPage.total);
      setError(null);
    } catch (cause) {
      if (requestId !== requestIdRef.current) return;
      setError(describeError(cause, '无法获取态势总览数据'));
    } finally {
      if (requestId === requestIdRef.current) {
        setInitialLoading(false);
        setRefreshing(false);
      }
    }
  }, []);

  useEffect(() => {
    const batchChanged = lastBatchRef.current !== selectedBatchId;
    lastBatchRef.current = selectedBatchId;

    if (batchChanged || dataVersion === 0) {
      pendingSinceRef.current = null;
      void fetchSnapshot(selectedBatchId);
      return;
    }

    const now = Date.now();
    if (pendingSinceRef.current === null) pendingSinceRef.current = now;
    const waited = now - pendingSinceRef.current;
    const sinceLast = now - lastFetchAtRef.current;
    const delay =
      waited >= MAX_REFRESH_WAIT_MS
        ? 0
        : Math.max(REFRESH_DEBOUNCE_MS, Math.max(0, MIN_REFRESH_GAP_MS - sinceLast));

    const timer = window.setTimeout(() => {
      pendingSinceRef.current = null;
      void fetchSnapshot(selectedBatchId);
    }, delay);

    return () => window.clearTimeout(timer);
  }, [selectedBatchId, dataVersion, fetchSnapshot]);

  useEffect(() => {
    if (!notice || notice.tone === 'error') return;
    const timer = window.setTimeout(() => setNotice(null), 6000);
    return () => window.clearTimeout(timer);
  }, [notice]);

  const startDemo = useCallback(async () => {
    setDemoPending(true);
    setNotice(null);
    try {
      const session = await startScenarioReplay(DEMO_SCENARIO_ID, DEMO_SPEED);
      setSelectedBatchId(session.batch_id);
      setNotice({ tone: 'info', text: `已启动演示回放（${DEMO_SPEED}x）` });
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
        setNotice({ tone: 'info', text: `已导出报告：${filename}` });
      } catch (cause) {
        setNotice({ tone: 'error', text: describeError(cause, '报告导出失败') });
      } finally {
        setExportingFormat(null);
      }
    },
    [selectedBatchId],
  );

  const replayActive =
    activeReplay != null && (activeReplay.status === 'running' || activeReplay.status === 'paused');

  const scope = useMemo(() => {
    if (!selectedBatchId) return null;
    const batch = batches.find((item) => item.batch_id === selectedBatchId) ?? null;
    return {
      label: batch ? batch.name : `批次 ${selectedBatchId.slice(0, 8)}`,
      title: batch ? `${batch.name}（${batch.batch_id}）` : selectedBatchId,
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

  const timelineRows = useMemo(() => toTimelineRows(overview?.timeline ?? []), [overview]);
  const timelineOption = useMemo(
    () => buildTimelineOption(timelineRows, theme),
    [timelineRows, theme],
  );

  const score = overview?.security_score ?? 100;
  const scoreMeta = scoreRating(score);
  const securityAlerts = overview?.security_alerts ?? 0;
  const privacyAlerts = overview?.privacy_alerts ?? 0;
  const highSeverity = overview?.high_severity_incidents ?? 0;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex min-w-0 items-center gap-2.5">
          {scope ? (
            <>
              <span className="truncate text-[14px] font-medium text-ink" title={scope.title}>
                {scope.label}
              </span>
              <button
                type="button"
                onClick={() => setSelectedBatchId(null)}
                className="shrink-0 text-[12px] text-info hover:underline"
              >
                切回全局
              </button>
            </>
          ) : null}
          {refreshing ? (
            <RefreshCw className="h-3.5 w-3.5 animate-spin text-ink-faint" aria-label="同步中" />
          ) : null}
        </div>

        <div className="flex flex-wrap items-center gap-2">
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

          {hasData ? (
            <>
              <button
                type="button"
                className="btn"
                disabled={exportingFormat !== null}
                onClick={() => void handleExport('markdown')}
              >
                {exportingFormat === 'markdown' ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                ) : (
                  <Download className="h-3.5 w-3.5" aria-hidden="true" />
                )}
                Markdown
              </button>
              <button
                type="button"
                className="btn"
                disabled={exportingFormat !== null}
                onClick={() => void handleExport('html')}
              >
                {exportingFormat === 'html' ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                ) : (
                  <Download className="h-3.5 w-3.5" aria-hidden="true" />
                )}
                HTML
              </button>
            </>
          ) : null}
        </div>
      </div>

      {notice ? (
        <div
          role={notice.tone === 'error' ? 'alert' : 'status'}
          aria-live="polite"
          className={cx(
            'rounded-lg border px-4 py-2.5 text-[12px]',
            notice.tone === 'error'
              ? 'border-security-critical/35 bg-security-critical/10 text-fg-critical'
              : 'border-info/35 bg-info/10 text-fg-info',
          )}
        >
          {notice.text}
        </div>
      ) : null}

      {error ? (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-security-critical/35 bg-security-critical/10 px-4 py-3 text-[12px] text-fg-critical"
        >
          <span>{error}</span>
          <button type="button" className="btn" onClick={() => void fetchSnapshot(selectedBatchId)}>
            重试
          </button>
        </div>
      ) : null}

      {initialLoading && !overview ? (
        <div className="space-y-5">
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            {[0, 1, 2, 3].map((slot) => (
              <div key={slot} className="panel h-[116px] animate-pulse p-5" />
            ))}
          </div>
          <div className="grid gap-5 xl:grid-cols-12">
            <div className={cx('panel animate-pulse xl:col-span-7', PRIMARY_ROW_HEIGHT)} />
            <div className={cx('panel animate-pulse xl:col-span-5', PRIMARY_ROW_HEIGHT)} />
          </div>
        </div>
      ) : !hasData && !error ? (
        <section className="panel flex flex-col items-center justify-center gap-4 px-6 py-20 text-center">
          <h2 className="display-title text-[16px] font-semibold text-ink">暂无分析数据</h2>
          <p className="max-w-md text-[13px] text-ink-muted">
            启动演示回放，或前往接入页上传日志文件开始分析。
          </p>
          <div className="mt-1 flex flex-wrap items-center justify-center gap-2.5">
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => void startDemo()}
              disabled={demoPending || replayActive}
            >
              <Play className="h-3.5 w-3.5" aria-hidden="true" />
              {demoPending ? '正在启动…' : '启动演示回放'}
            </button>
            <Link to="/ingest" className="btn">
              前往回放与上传
            </Link>
          </div>
        </section>
      ) : (
        <>
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <KpiCard
              label="综合安全评分"
              value={formatCount(score)}
              unit="/ 100"
              valueClassName={scoreMeta.value}
              badge={
                <span
                  className={cx(
                    'inline-flex items-center gap-1 rounded border px-2 py-0.5 text-[12px] font-medium leading-none',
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
            </KpiCard>

            <KpiCard
              label="日志事件总量"
              value={formatCount(overview?.total_events ?? 0)}
              unit="条"
            />

            <KpiCard
              label="安全威胁告警"
              value={formatCount(securityAlerts)}
              unit="条"
              valueClassName={securityAlerts > 0 ? 'text-security-critical' : 'text-ink'}
              badge={
                highSeverity > 0 ? (
                  <span className="inline-flex items-center rounded border border-security-high/40 bg-security-high/10 px-2 py-0.5 text-[12px] font-medium leading-none text-fg-high">
                    高危 {formatCount(highSeverity)}
                  </span>
                ) : null
              }
            />

            <KpiCard
              label="隐私侵犯告警"
              value={formatCount(privacyAlerts)}
              unit="条"
              valueClassName={privacyAlerts > 0 ? 'text-privacy-sensitive' : 'text-ink'}
            />
          </div>

          <div className="grid gap-5 xl:grid-cols-12">
            <section className={cx('panel flex min-w-0 flex-col xl:col-span-7', PRIMARY_ROW_HEIGHT)}>
              <div className="panel-head px-5 py-3.5">
                <h2 className="panel-title text-[14px]">双域风险趋势</h2>
                <div className="flex shrink-0 items-center gap-4 text-[12px] text-ink-muted">
                  <span className="flex items-center gap-1.5">
                    <span className="h-2 w-2 rounded-full bg-security-critical" aria-hidden="true" />
                    安全威胁
                    <span className="mono text-ink">{formatCount(securityAlerts)}</span>
                  </span>
                  <span className="flex items-center gap-1.5">
                    <span className="h-2 w-2 rounded-full bg-privacy-sensitive" aria-hidden="true" />
                    隐私侵犯
                    <span className="mono text-ink">{formatCount(privacyAlerts)}</span>
                  </span>
                </div>
              </div>
              <div className="min-h-0 flex-1 px-3 pb-3">
                <EChartBox
                  option={timelineOption}
                  height="100%"
                  loading={initialLoading}
                  emptyTitle="暂无风险趋势数据"
                />
              </div>
            </section>

            <section className={cx('panel flex min-w-0 flex-col xl:col-span-5', PRIMARY_ROW_HEIGHT)}>
              <div className="panel-head px-5 py-3.5">
                <div className="flex items-center gap-2">
                  <h2 className="panel-title text-[14px]">最新告警</h2>
                  <span className="mono text-[12px] text-ink-faint">{formatCount(alertsTotal)}</span>
                </div>
                <Link to="/incidents" className="shrink-0 text-[12px] text-info hover:underline">
                  查看全部 →
                </Link>
              </div>
              {stream.length === 0 ? (
                <div className="flex min-h-0 flex-1 items-center justify-center px-6 text-[13px] text-ink-faint">
                  当前无告警
                </div>
              ) : (
                <ul className="min-h-0 flex-1 divide-y divide-line overflow-y-auto">
                  {stream.map((alert) => (
                    <li key={alert.alert_id}>
                      <Link
                        to={
                          alert.incident_id
                            ? `/incidents?id=${encodeURIComponent(alert.incident_id)}`
                            : '/incidents'
                        }
                        className="group relative flex items-center gap-3 dark:min-h-[44px] px-5 py-3.5 transition-colors hover:bg-surface-raised/50 dark:hover:bg-white/[.06]"
                      >
                        <span
                          aria-hidden="true"
                          className={cx(
                            'absolute bottom-2.5 left-0 top-2.5 w-0.5 rounded-r',
                            DOMAIN_RAIL_CLASS[alert.risk_domain] ?? 'bg-line-strong',
                          )}
                        />
                        <SeverityBadge severity={alert.severity} />
                        <span className="min-w-0 flex-1 truncate text-[13px] font-medium text-ink transition-colors group-hover:text-info">
                          {alert.title}
                        </span>
                        <ChevronRight
                          className="h-4 w-4 shrink-0 text-ink-faint/80 transition-transform group-hover:translate-x-0.5 dark:group-hover:translate-x-0 group-hover:text-ink-muted"
                          aria-hidden="true"
                        />
                      </Link>
                    </li>
                  ))}
                </ul>
              )}
            </section>
          </div>
        </>
      )}
    </div>
  );
}
