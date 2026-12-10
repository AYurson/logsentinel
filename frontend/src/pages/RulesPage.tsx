import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import { AlertTriangle, RefreshCw, RotateCcw, Search, SlidersHorizontal, X } from 'lucide-react';
import { listRules, updateRule } from '../api/client';
import { RISK_DOMAIN_LABELS, RiskDomainBadge, SeverityBadge, StageBadge } from '../components/soc/Badges';
import { FilterSelect } from '../components/ui/FilterSelect';
import { EmptyState } from '../components/ui/EmptyState';
import { useSoc } from '../context/SocContext';
import { useThrottledRefresh } from '../hooks/useThrottledRefresh';
import { cx, describeError, formatCount } from '../lib/format';
import type { RiskDomain, Rule, RuleType } from '../types/api';
import { RISK_DOMAINS } from '../types/api';
import { RuleDrawer } from './rules/RuleDrawer';
import { PlatformTag, RULE_TYPE_LABELS, RuleRow, ToggleSwitch } from './rules/RuleRow';

const RULE_TYPES: RuleType[] = ['single', 'threshold', 'sequence', 'correlation'];
const RULE_GROUP_ORDER = ['SEC', 'PRIV', 'CORR', 'ANDR'];
const REFRESH_THROTTLE_MS = 500;

function ruleGroupRank(ruleId: string): number {
  const prefix = ruleId.split('-')[0] ?? '';
  const index = RULE_GROUP_ORDER.indexOf(prefix);
  return index === -1 ? RULE_GROUP_ORDER.length : index;
}

export function RulesPage() {
  const { dataVersion } = useSoc();

  const [rules, setRules] = useState<Rule[]>([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [loadedOnce, setLoadedOnce] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [domainFilter, setDomainFilter] = useState<RiskDomain | ''>('');
  const [typeFilter, setTypeFilter] = useState<RuleType | ''>('');
  const [keyword, setKeyword] = useState('');

  const [selectedRuleId, setSelectedRuleId] = useState<string | null>(null);
  const [pendingIds, setPendingIds] = useState<string[]>([]);
  const [notice, setNotice] = useState<{ tone: 'error' | 'success'; text: string } | null>(null);
  const { refreshTick, markFetched } = useThrottledRefresh(dataVersion, REFRESH_THROTTLE_MS);

  const requestIdRef = useRef(0);

  const fetchRules = useCallback(async () => {
    const requestId = ++requestIdRef.current;
    markFetched();
    setRefreshing(true);
    try {
      const result = await listRules();
      if (requestId !== requestIdRef.current) return;
      setRules(result);
      setError(null);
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
  }, []);

  useEffect(() => {
    void fetchRules();
  }, [fetchRules, refreshTick]);

  const sortedRules = useMemo(
    () =>
      [...rules].sort((a, b) => {
        const rank = ruleGroupRank(a.rule_id) - ruleGroupRank(b.rule_id);
        return rank !== 0 ? rank : a.rule_id.localeCompare(b.rule_id, 'en');
      }),
    [rules],
  );

  const stats = useMemo(
    () => ({
      total: rules.length,
      enabled: rules.filter((rule) => rule.enabled).length,
      security: rules.filter((rule) => rule.risk_domain === 'security').length,
      privacy: rules.filter((rule) => rule.risk_domain === 'privacy').length,
      correlation: rules.filter((rule) => rule.rule_type === 'correlation').length,
      android: rules.filter((rule) => rule.platform === 'android').length,
    }),
    [rules],
  );

  const visibleRules = useMemo(() => {
    const needle = keyword.trim().toLowerCase();
    return sortedRules.filter((rule) => {
      if (domainFilter && rule.risk_domain !== domainFilter) return false;
      if (typeFilter && rule.rule_type !== typeFilter) return false;
      if (!needle) return true;
      const haystack = `${rule.rule_id} ${rule.name} ${rule.description} ${rule.stage ?? ''}`;
      return haystack.toLowerCase().includes(needle);
    });
  }, [sortedRules, domainFilter, typeFilter, keyword]);

  const selectedRule = useMemo(
    () => (selectedRuleId ? rules.find((rule) => rule.rule_id === selectedRuleId) ?? null : null),
    [rules, selectedRuleId],
  );

  const hasActiveFilters = domainFilter !== '' || typeFilter !== '' || keyword.trim() !== '';

  const resetFilters = () => {
    setDomainFilter('');
    setTypeFilter('');
    setKeyword('');
  };

  const applyRule = useCallback((updated: Rule) => {
    setRules((previous) =>
      previous.map((item) => (item.rule_id === updated.rule_id ? updated : item)),
    );
  }, []);

  const toggleRule = useCallback(
    async (rule: Rule) => {
      const nextEnabled = !rule.enabled;
      setNotice(null);
      setRules((previous) =>
        previous.map((item) =>
          item.rule_id === rule.rule_id ? { ...item, enabled: nextEnabled } : item,
        ),
      );
      setPendingIds((previous) =>
        previous.includes(rule.rule_id) ? previous : [...previous, rule.rule_id],
      );
      try {
        const updated = await updateRule(rule.rule_id, { enabled: nextEnabled });
        applyRule(updated);
      } catch (cause) {
        setRules((previous) =>
          previous.map((item) =>
            item.rule_id === rule.rule_id ? { ...item, enabled: rule.enabled } : item,
          ),
        );
        setNotice({
          tone: 'error',
          text: `${rule.rule_id} 启停失败，已回滚：${describeError(cause)}`,
        });
      } finally {
        setPendingIds((previous) => previous.filter((id) => id !== rule.rule_id));
      }
    },
    [applyRule],
  );

  const statItems: { label: string; value: number; hint: string; dot?: string }[] = [
    { label: '总规则数', value: stats.total, hint: 'YAML + 覆盖' },
    { label: '已启用', value: stats.enabled, hint: 'enabled' },
    {
      label: '安全域规则',
      value: stats.security,
      hint: 'security',
      dot: 'bg-security-critical',
    },
    {
      label: '隐私域规则',
      value: stats.privacy,
      hint: 'privacy',
      dot: 'bg-privacy-sensitive',
    },
    { label: '跨源关联规则', value: stats.correlation, hint: 'correlation' },
    { label: 'Android 契约规则', value: stats.android, hint: 'android 二期' },
  ];

  const showSkeleton = loading && !loadedOnce;

  const emptyContent = hasActiveFilters ? (
    <EmptyState
      title="无匹配规则"
      description="关键字同时匹配规则 ID、名称、描述与攻击阶段。"
      action={
        <button type="button" onClick={resetFilters} className="btn">
          <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
          重置筛选
        </button>
      }
    />
  ) : (
    <EmptyState
      title="规则库为空"
      description="规则来自后端 rules 目录下的 YAML 定义，请确认服务已加载规则库。"
    />
  );

  let desktopBody: ReactNode;
  if (showSkeleton) {
    desktopBody = Array.from({ length: 8 }, (_, index) => (
      <tr key={`skeleton-${index}`} className="border-b border-line/40">
        {Array.from({ length: 10 }, (_, cell) => (
          <td key={cell} className="px-2.5 py-2.5">
            <span
              className={cx(
                'block h-2.5 animate-pulse rounded-sm bg-surface-raised',
                cell === 0 ? 'w-14' : cell === 1 ? 'w-40' : 'w-12',
              )}
            />
          </td>
        ))}
      </tr>
    ));
  } else if (visibleRules.length === 0) {
    desktopBody = (
      <tr>
        <td colSpan={10} className="px-4 py-10">
          {emptyContent}
        </td>
      </tr>
    );
  } else {
    desktopBody = visibleRules.map((rule) => (
      <RuleRow
        key={rule.rule_id}
        rule={rule}
        pending={pendingIds.includes(rule.rule_id)}
        selected={rule.rule_id === selectedRuleId}
        onToggle={(target) => void toggleRule(target)}
        onOpen={setSelectedRuleId}
      />
    ));
  }

  return (
    <div className="space-y-3">
      <section className="panel overflow-hidden" aria-label="规则库统计">
        <div className="grid grid-cols-2 gap-px bg-line sm:grid-cols-3 xl:grid-cols-6">
          {statItems.map((item) => (
            <div key={item.label} className="bg-surface px-4 py-3">
              <div className="flex items-center gap-2">
                {item.dot ? (
                  <span
                    className={cx('h-1.5 w-1.5 shrink-0 rounded-full', item.dot)}
                    aria-hidden="true"
                  />
                ) : null}
                <span className="truncate text-[12px] text-ink-muted">{item.label}</span>
              </div>
              <p className="mono mt-2 text-[22px] font-medium leading-none text-ink">
                {formatCount(item.value)}
              </p>
              <p className="mono mt-1.5 truncate text-[11px] text-ink-faint">{item.hint}</p>
            </div>
          ))}
        </div>
      </section>

      <section className="panel px-3 py-2.5" aria-label="规则筛选">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
          <div className="relative min-w-[220px] flex-1">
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
              placeholder="检索规则 ID、名称、描述或攻击阶段"
              aria-label="规则关键字"
              className="field pl-8 pr-8"
            />
            {keyword ? (
              <button
                type="button"
                onClick={() => setKeyword('')}
                aria-label="清空关键字"
                className="absolute right-2 top-1/2 -translate-y-1/2 rounded p-0.5 text-ink-faint transition-colors hover:text-ink"
              >
                <X className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
            ) : null}
          </div>

          <FilterSelect
            label="风险域"
            value={domainFilter}
            onChange={(value) => setDomainFilter(value as RiskDomain | '')}
            options={[
              { value: '', label: '全部' },
              ...RISK_DOMAINS.map((domain) => ({
                value: domain,
                label: `${domain} · ${RISK_DOMAIN_LABELS[domain]}`,
              })),
            ]}
          />
          <FilterSelect
            label="类型"
            value={typeFilter}
            onChange={(value) => setTypeFilter(value as RuleType | '')}
            options={[
              { value: '', label: '全部' },
              ...RULE_TYPES.map((type) => ({
                value: type,
                label: `${type} · ${RULE_TYPE_LABELS[type]}`,
              })),
            ]}
          />

          <button type="button" onClick={resetFilters} className="btn">
            <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
            重置筛选
          </button>

          <p className="mono ml-auto whitespace-nowrap text-[12px] text-ink" aria-live="polite">
            显示 <span className="font-medium">{formatCount(visibleRules.length)}</span> /{' '}
            {formatCount(rules.length)} 条
          </p>
        </div>
      </section>

      <section className="panel flex min-w-0 flex-col" aria-label="检测规则清单">
        <header className="panel-head">
          <div className="min-w-0">
            <h2 className="panel-title">检测规则清单</h2>
            <p className="panel-note">点击规则行或「调参」打开说明与在线阈值微调抽屉</p>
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
              onClick={() => void fetchRules()}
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
            className="flex items-start gap-2 border-b border-line bg-security-critical/5 px-4 py-2.5 text-[12px] text-fg-critical"
            role="alert"
          >
            <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span className="min-w-0 flex-1">规则加载失败：{error}</span>
            <button type="button" onClick={() => void fetchRules()} className="btn px-2 py-1">
              重试
            </button>
          </div>
        ) : null}

        {notice ? (
          <div
            className={cx(
              'flex items-start gap-2 border-b border-line px-4 py-2.5 text-[12px]',
              notice.tone === 'error' ? 'bg-security-critical/5 text-fg-critical' : 'text-fg-baseline',
            )}
            role="alert"
          >
            <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span className="min-w-0 flex-1">{notice.text}</span>
            <button type="button" onClick={() => setNotice(null)} className="btn px-2 py-1">
              关闭
            </button>
          </div>
        ) : null}

        {/* 桌面端（>= 768px）：fixed 布局确保 1270–1440px 无需横向滚动即可展示开关与调参按钮 */}
        <div className="hidden md:block">
          <table className="w-full table-fixed border-collapse">
            <colgroup>
              <col className="w-[84px]" />
              <col />
              <col className="w-[72px]" />
              <col className="w-[88px]" />
              <col className="w-[70px]" />
              <col className="w-[80px]" />
              <col className="w-[84px]" />
              <col className="w-[54px]" />
              <col className="w-[56px]" />
              <col className="w-[76px]" />
            </colgroup>
            <thead>
              <tr className="border-b border-line">
                <th scope="col" className="table-head">
                  规则 ID
                </th>
                <th scope="col" className="table-head">
                  名称
                </th>
                <th scope="col" className="table-head">
                  平台
                </th>
                <th scope="col" className="table-head">
                  风险域
                </th>
                <th scope="col" className="table-head">
                  级别
                </th>
                <th scope="col" className="table-head">
                  类型
                </th>
                <th scope="col" className="table-head">
                  攻击阶段
                </th>
                <th scope="col" className="table-head text-right">
                  命中
                </th>
                <th scope="col" className="table-head">
                  启用
                </th>
                <th scope="col" className="table-head text-right">
                  操作
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line/60">{desktopBody}</tbody>
          </table>
        </div>

        {/* 移动端（< 768px）卡片列表 */}
        <div className="md:hidden">
          {showSkeleton ? (
            <div className="space-y-2 p-3">
              {[0, 1, 2, 3].map((idx) => (
                <div key={idx} className="h-24 animate-pulse rounded-md bg-surface-raised/60" />
              ))}
            </div>
          ) : visibleRules.length === 0 ? (
            <div className="px-4 py-10">{emptyContent}</div>
          ) : (
            <ul className="divide-y divide-line">
              {visibleRules.map((rule) => {
                const hitCount = rule.hit_count ?? 0;
                return (
                  <li
                    key={rule.rule_id}
                    className={cx(
                      'space-y-2 p-3 transition-colors',
                      rule.rule_id === selectedRuleId ? 'bg-surface-raised/60' : 'hover:bg-surface-raised/30',
                    )}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => setSelectedRuleId(rule.rule_id)}
                          className="mono rounded text-left text-[12px] font-medium text-ink transition-colors hover:text-info focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-line-strong"
                        >
                          {rule.rule_id}
                        </button>
                        <PlatformTag platform={rule.platform} />
                      </div>
                      <div className="flex items-center gap-2">
                        <span className="mono text-[11px] text-ink-faint">命中 {formatCount(hitCount)}</span>
                        <ToggleSwitch
                          checked={rule.enabled}
                          disabled={pendingIds.includes(rule.rule_id)}
                          label={`${rule.enabled ? '停用' : '启用'}规则 ${rule.rule_id}`}
                          onChange={() => void toggleRule(rule)}
                        />
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => setSelectedRuleId(rule.rule_id)}
                      className={cx(
                        'block w-full text-left text-[13px] font-medium transition-colors hover:text-info focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-line-strong',
                        rule.enabled ? 'text-ink' : 'text-ink-muted',
                      )}
                    >
                      {rule.name}
                    </button>
                    <div className="flex flex-wrap items-center gap-1.5">
                      <RiskDomainBadge riskDomain={rule.risk_domain} />
                      <SeverityBadge severity={rule.severity} />
                      <StageBadge stage={rule.stage} />
                      <button
                        type="button"
                        onClick={() => setSelectedRuleId(rule.rule_id)}
                        className="btn ml-auto px-2 py-1 text-[11px]"
                      >
                        <SlidersHorizontal className="h-3 w-3" aria-hidden="true" />
                        调参
                      </button>
                    </div>
                  </li>
                );
              })}
            </ul>
          )}
        </div>
      </section>

      {selectedRule ? (
        <RuleDrawer rule={selectedRule} onClose={() => setSelectedRuleId(null)} onSaved={applyRule} />
      ) : null}
    </div>
  );
}
