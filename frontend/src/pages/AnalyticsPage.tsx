import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { RefreshCw } from 'lucide-react';
import { getDashboardOverview } from '../api/client';
import { RISK_DOMAIN_LABELS } from '../components/soc/Badges';
import { EChartBox } from '../components/soc/EChartBox';
import { EmptyState } from '../components/ui/EmptyState';
import { useSoc } from '../context/SocContext';
import { useTheme } from '../context/ThemeContext';
import { cx, describeError, formatCount, formatUtcCompact } from '../lib/format';
import { sourceColorOf } from '../theme/chart';
import type { DashboardOverview, RiskDomain } from '../types/api';
import { buildResourceOption, buildSourceOption } from './dashboard/chartOptions';

const DOMAIN_DOT_CLASS: Record<RiskDomain, string> = {
  security: 'bg-security-critical',
  privacy: 'bg-privacy-sensitive',
  neutral: 'bg-baseline',
};

export function AnalyticsPage() {
  const navigate = useNavigate();
  const { theme } = useTheme();
  const { selectedBatchId, dataVersion } = useSoc();

  const [overview, setOverview] = useState<DashboardOverview | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const requestIdRef = useRef(0);

  const fetchOverview = useCallback(async () => {
    const requestId = ++requestIdRef.current;
    try {
      const data = await getDashboardOverview(selectedBatchId);
      if (requestId !== requestIdRef.current) return;
      setOverview(data);
      setError(null);
    } catch (cause) {
      if (requestId !== requestIdRef.current) return;
      setError(describeError(cause, '加载风险统计失败'));
    } finally {
      if (requestId === requestIdRef.current) setLoading(false);
    }
  }, [selectedBatchId]);

  useEffect(() => {
    void fetchOverview();
  }, [fetchOverview, dataVersion]);

  const resourceOption = useMemo(
    () => buildResourceOption(overview?.top_sensitive_resources ?? [], theme),
    [overview, theme],
  );
  const sourceOption = useMemo(
    () => buildSourceOption(overview?.source_distribution ?? [], overview?.total_events ?? 0, theme),
    [overview, theme],
  );

  if (error && !overview) {
    return (
      <section className="panel py-16">
        <EmptyState
          title="加载失败"
          description={error}
          action={
            <button type="button" className="btn" onClick={() => void fetchOverview()}>
              <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
              重试
            </button>
          }
        />
      </section>
    );
  }

  return (
    <div className="space-y-5">
      <div className="grid gap-5 lg:grid-cols-12">
        <section className="panel flex h-[380px] min-w-0 flex-col lg:col-span-7">
          <div className="panel-head px-5 py-3.5">
            <h2 className="panel-title text-[14px]">Top 受访敏感资源</h2>
            <div className="flex shrink-0 items-center gap-3 text-[12px] text-ink-muted">
              <span className="flex items-center gap-1.5">
                <span className="h-2 w-2 rounded-sm bg-security-critical" aria-hidden="true" />
                安全
              </span>
              <span className="flex items-center gap-1.5">
                <span className="h-2 w-2 rounded-sm bg-privacy-sensitive" aria-hidden="true" />
                隐私
              </span>
            </div>
          </div>
          <div className="min-h-0 flex-1 px-3 pb-3">
            <EChartBox
              option={resourceOption}
              height="100%"
              loading={loading}
              emptyTitle="暂无受访敏感资源"
            />
          </div>
        </section>

        <section className="panel flex h-[380px] min-w-0 flex-col lg:col-span-5">
          <div className="panel-head px-5 py-3.5">
            <h2 className="panel-title text-[14px]">日志源占比</h2>
          </div>
          <div className="flex min-h-0 flex-1 flex-col px-4 pb-4">
            <div className="h-[210px]">
              <EChartBox
                option={sourceOption}
                height="100%"
                loading={loading}
                emptyTitle="暂无日志源分布"
              />
            </div>
            <ul className="mt-auto space-y-2 pt-3">
              {(overview?.source_distribution ?? []).map((item) => (
                <li key={item.source_type} className="flex items-center gap-2.5 text-[12px]">
                  <span
                    className="h-2.5 w-2.5 shrink-0 rounded-sm"
                    style={{ backgroundColor: sourceColorOf(item.source_type, theme) }}
                    aria-hidden="true"
                  />
                  <span className="mono text-ink-muted">{item.source_type}</span>
                  <span className="mono ml-auto text-ink">{formatCount(item.count)}</span>
                  <span className="mono w-14 text-right text-ink-faint">
                    {(item.ratio * 100).toFixed(1)}%
                  </span>
                </li>
              ))}
            </ul>
          </div>
        </section>
      </div>

      <section className="panel flex min-w-0 flex-col">
        <div className="panel-head px-5 py-3.5">
          <h2 className="panel-title text-[14px]">Top 攻击源 IP</h2>
          <span className="mono text-[12px] text-ink-faint">
            {(overview?.top_source_ips.length ?? 0) > 0
              ? `Top ${overview?.top_source_ips.length}`
              : '—'}
          </span>
        </div>

        {(overview?.top_source_ips.length ?? 0) === 0 ? (
          <div className="py-12 text-center text-[13px] text-ink-faint">暂无来源 IP 记录</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse">
              <thead>
                <tr className="border-b border-line">
                  <th className="table-head px-5 py-3">攻击源 IP</th>
                  <th className="table-head px-5 py-3">风险域</th>
                  <th className="table-head px-5 py-3 text-right">命中数</th>
                  <th className="table-head px-5 py-3 text-right">最近出现（UTC）</th>
                </tr>
              </thead>
              <tbody>
                {(overview?.top_source_ips ?? []).map((item) => {
                  const target = `/logs?q=${encodeURIComponent(item.source_ip)}`;
                  const domain = item.risk_domain as RiskDomain;
                  return (
                    <tr
                      key={item.source_ip}
                      onClick={() => navigate(target)}
                      className="cursor-pointer border-b border-line/60 transition-colors last:border-b-0 hover:bg-surface-raised/50 dark:hover:bg-white/[.06]"
                    >
                      <td className="table-cell-nowrap mono px-5 py-3 font-medium">
                        <Link
                          to={target}
                          onClick={(event) => event.stopPropagation()}
                          className="text-ink hover:text-info"
                        >
                          {item.source_ip}
                        </Link>
                      </td>
                      <td className="table-cell-nowrap px-5 py-3">
                        <span className="inline-flex items-center gap-1.5 text-[12px] text-ink-muted">
                          <span
                            className={cx(
                              'h-2 w-2 rounded-full',
                              DOMAIN_DOT_CLASS[domain] ?? 'bg-ink-faint',
                            )}
                            aria-hidden="true"
                          />
                          {RISK_DOMAIN_LABELS[domain] ?? domain}
                        </span>
                      </td>
                      <td className="table-cell-nowrap mono px-5 py-3 text-right">
                        {formatCount(item.count)}
                      </td>
                      <td className="table-cell-nowrap mono px-5 py-3 text-right text-ink-muted">
                        {formatUtcCompact(item.last_seen)}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
