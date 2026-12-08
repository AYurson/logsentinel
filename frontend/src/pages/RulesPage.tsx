/**
 * 规则管理页（路由 `/rules`）
 *
 * - 顶部统计条：总规则数 / 已启用 / 安全域 / 隐私域 / 跨源关联 / Android 二期契约，并按风险域、类型、关键字筛选。
 * - 规则清单表：ID、名称、平台、风险域、级别、类型、攻击阶段、累计命中、即时启停开关（乐观更新 + 失败回滚）。
 * - 右侧抽屉：规则描述、匹配条件、关联阶段、内置处置建议，以及启停 / 级别 / 聚合参数的在线微调表单。
 * - 数据一律来自 `GET /api/v1/rules`（listRules）与 `PATCH /api/v1/rules/{rule_id}`（updateRule），随 dataVersion 刷新。
 */

import { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import {
  AlertTriangle,
  Check,
  ChevronDown,
  RefreshCw,
  RotateCcw,
  Search,
  SlidersHorizontal,
  X,
} from 'lucide-react';
import { ApiRequestError, listRules, updateRule } from '../api/client';
import {
  RISK_DOMAIN_LABELS,
  RiskDomainBadge,
  SEVERITY_LABELS,
  SeverityBadge,
  StageBadge,
} from '../components/soc/Badges';
import { useSoc } from '../context/SocContext';
import type {
  Platform,
  RiskDomain,
  Rule,
  RuleMatch,
  RuleType,
  RuleUpdatePayload,
  Severity,
} from '../types/api';
import { RISK_DOMAINS, SEVERITY_ORDER } from '../types/api';

/* ------------------------------------------------------------------ */
/* 常量与文案                                                           */
/* ------------------------------------------------------------------ */

/** 规则类型中文标签：表格与抽屉统一「中文 + 等宽英文原值」。 */
const RULE_TYPE_LABELS: Record<RuleType, string> = {
  single: '单条命中',
  threshold: '阈值聚合',
  sequence: '时序前置',
  correlation: '跨源关联',
};

const RULE_TYPES: RuleType[] = ['single', 'threshold', 'sequence', 'correlation'];

/** 展示分组顺序：安全 → 隐私 → 跨源关联 → Android 契约，与规则库 YAML 的分族一致。 */
const RULE_GROUP_ORDER = ['SEC', 'PRIV', 'CORR', 'ANDR'];

/** SSE 推送触发的重取节流：回放期间告警高频到达，500ms 内最多重取一次。 */
const REFRESH_THROTTLE_MS = 500;

/** 可在线微调的聚合参数及其合法范围（后端只做整数落库，范围校验在前端完成）。 */
const NUMERIC_FIELDS = [
  {
    key: 'threshold',
    label: '触发阈值',
    unit: '次',
    min: 1,
    max: 10000,
    hint: '同一分组在时间窗内累计到该次数即触发',
  },
  {
    key: 'window_seconds',
    label: '时间窗',
    unit: '秒',
    min: 1,
    max: 86400,
    hint: '滑动窗口长度，最长 24 小时',
  },
  {
    key: 'cooldown_seconds',
    label: '冷却时间',
    unit: '秒',
    min: 0,
    max: 86400,
    hint: '触发后抑制同一分组再次告警的时长',
  },
] as const;

type NumericKey = (typeof NUMERIC_FIELDS)[number]['key'];

interface RuleDraft {
  enabled: boolean;
  severity: Severity;
  threshold: string;
  window_seconds: string;
  cooldown_seconds: string;
}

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

function describeError(cause: unknown): string {
  if (cause instanceof ApiRequestError) return cause.detail;
  if (cause instanceof Error && cause.message) return cause.message;
  return '请求失败，请确认后端服务已启动';
}

function toInput(value: number | null | undefined): string {
  return value == null ? '' : String(value);
}

function draftFromRule(rule: Rule): RuleDraft {
  return {
    enabled: rule.enabled,
    severity: rule.severity,
    threshold: toInput(rule.threshold),
    window_seconds: toInput(rule.window_seconds),
    cooldown_seconds: toInput(rule.cooldown_seconds),
  };
}

/** 聚合参数仅对 threshold / sequence / correlation 规则有意义，single 规则不展示。 */
function numericFieldsApply(rule: Rule): boolean {
  return rule.rule_type === 'threshold' || rule.rule_type === 'sequence' || rule.rule_type === 'correlation';
}

function toList(value: string | string[] | undefined | null): string[] {
  if (value == null) return [];
  return Array.isArray(value) ? value : [value];
}

/** 匹配条件摘要：只展示契约暴露的 5 个键，值为空则整行省略。 */
function matchRows(match: RuleMatch): { label: string; values: string[] }[] {
  const rows: { label: string; values: string[] }[] = [];
  const sourceType = toList(match.source_type);
  if (sourceType.length > 0) rows.push({ label: 'source_type', values: sourceType });
  const action = toList(match.action);
  if (action.length > 0) rows.push({ label: 'action', values: action });
  const outcome = toList(match.outcome);
  if (outcome.length > 0) rows.push({ label: 'outcome', values: outcome });
  const globs = toList(match.resource_target_glob);
  if (globs.length > 0) rows.push({ label: 'resource_target_glob', values: globs });
  const excluded = toList(match.exclude_actor_process);
  if (excluded.length > 0) rows.push({ label: 'exclude_actor_process', values: excluded });
  return rows;
}

function ruleGroupRank(ruleId: string): number {
  const prefix = ruleId.split('-')[0] ?? '';
  const index = RULE_GROUP_ORDER.indexOf(prefix);
  return index === -1 ? RULE_GROUP_ORDER.length : index;
}

/* ------------------------------------------------------------------ */
/* 局部组件                                                             */
/* ------------------------------------------------------------------ */

/** 规则描述里的 `{{变量}}` 模板占位符：以等宽浅底标记，避免被误读成真实取值。 */
function TemplateText({ text }: { text: string }) {
  const parts = text.split(/({{[^}]+}})/g);
  return (
    <>
      {parts.map((part, index) =>
        part.startsWith('{{') && part.endsWith('}}') ? (
          <code
            key={index}
            className="mono mx-0.5 rounded bg-surface-raised px-1 text-[11px] text-ink-muted"
            title="规则模板变量，命中时由事件字段渲染"
          >
            {part}
          </code>
        ) : (
          <span key={index}>{part}</span>
        ),
      )}
    </>
  );
}

/** 条件 / 键值展示用的等宽标记：允许长路径与 glob 换行，避免撑破抽屉。 */
function ValueChip({ value }: { value: string }) {
  return (
    <span className="mono break-all rounded border border-line bg-surface-raised/70 px-1.5 py-0.5 text-[11px] leading-none text-ink-muted">
      {value}
    </span>
  );
}

function PlatformTag({ platform }: { platform: Platform }) {
  if (platform === 'android') {
    return (
      <span
        className="inline-flex items-center whitespace-nowrap rounded border border-dashed border-line-strong px-1.5 py-0.5 font-mono text-[11px] leading-none text-ink-muted"
        title="二期 Android 契约规则：仅需 logcat 解析器即可走通完整管道"
      >
        Android 契约
      </span>
    );
  }
  return (
    <span className="chip" title="Linux 主机日志规则">
      Linux
    </span>
  );
}

/** 启停开关：1px 细边框 + 语义色圆点，绿色只表达「启用」这一状态。 */
function ToggleSwitch({
  checked,
  disabled = false,
  label,
  onChange,
}: {
  checked: boolean;
  disabled?: boolean;
  label: string;
  onChange: () => void;
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      disabled={disabled}
      onClick={(event) => {
        event.stopPropagation();
        onChange();
      }}
      className={cx(
        'relative inline-flex h-4 w-7 shrink-0 items-center rounded-full border transition-colors',
        checked ? 'border-baseline/50 bg-baseline/20' : 'border-line-strong bg-surface-raised',
        disabled && 'cursor-not-allowed opacity-60',
      )}
    >
      <span
        aria-hidden="true"
        className={cx(
          'absolute h-2.5 w-2.5 rounded-full transition-all',
          checked ? 'left-[14px] bg-baseline' : 'left-[2px] bg-ink-faint',
        )}
      />
    </button>
  );
}

interface SelectOption {
  value: string;
  label: string;
}

/** 带前置标签的原生下拉：紧凑、可键盘操作。 */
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

interface RuleRowProps {
  rule: Rule;
  pending: boolean;
  selected: boolean;
  onToggle: (rule: Rule) => void;
  onOpen: (ruleId: string) => void;
}

function RuleRow({ rule, pending, selected, onToggle, onOpen }: RuleRowProps) {
  const hitCount = rule.hit_count ?? 0;
  return (
    <tr
      onClick={() => onOpen(rule.rule_id)}
      className={cx(
        'cursor-pointer transition-colors',
        selected ? 'bg-surface-raised/70' : 'hover:bg-surface-raised/40',
      )}
    >
      <td className="mono whitespace-nowrap px-3 py-2 text-[12px] text-ink">{rule.rule_id}</td>
      <td className="max-w-[320px] px-3 py-2">
        <span
          className={cx('block truncate text-[12px]', rule.enabled ? 'text-ink' : 'text-ink-muted')}
          title={rule.name}
        >
          {rule.name}
        </span>
      </td>
      <td className="whitespace-nowrap px-3 py-2">
        <PlatformTag platform={rule.platform} />
      </td>
      <td className="whitespace-nowrap px-3 py-2">
        <RiskDomainBadge riskDomain={rule.risk_domain} />
      </td>
      <td className="whitespace-nowrap px-3 py-2">
        <SeverityBadge severity={rule.severity} />
      </td>
      <td className="whitespace-nowrap px-3 py-2">
        <span className="inline-flex items-center gap-1.5">
          <span className="text-[12px] text-ink-muted">
            {RULE_TYPE_LABELS[rule.rule_type] ?? rule.rule_type}
          </span>
          <span className="mono text-[10px] text-ink-faint">{rule.rule_type}</span>
        </span>
      </td>
      <td className="whitespace-nowrap px-3 py-2">
        <StageBadge stage={rule.stage} />
      </td>
      <td className="whitespace-nowrap px-3 py-2 text-right">
        {hitCount > 0 ? (
          <span
            className="mono inline-flex items-center rounded border border-line-strong bg-surface-raised px-1.5 py-0.5 text-[11px] font-medium leading-none text-ink"
            title={`累计命中 ${formatCount(hitCount)} 次`}
          >
            {formatCount(hitCount)}
          </span>
        ) : (
          <span className="mono text-[11px] text-ink-faint" title="暂无命中">
            0
          </span>
        )}
      </td>
      <td className="whitespace-nowrap px-3 py-2">
        <ToggleSwitch
          checked={rule.enabled}
          disabled={pending}
          label={`${rule.enabled ? '停用' : '启用'}规则 ${rule.rule_id}`}
          onChange={() => onToggle(rule)}
        />
      </td>
      <td className="whitespace-nowrap px-3 py-2 text-right">
        <button
          type="button"
          onClick={(event) => {
            event.stopPropagation();
            onOpen(rule.rule_id);
          }}
          className="btn px-2 py-1"
        >
          <SlidersHorizontal className="h-3 w-3" aria-hidden="true" />
          配置/详情
        </button>
      </td>
    </tr>
  );
}

interface RuleDrawerProps {
  rule: Rule;
  onClose: () => void;
  onSaved: (updated: Rule) => void;
}

/** 右侧滑出抽屉：规则说明 + 在线调参表单（Esc / 遮罩可关闭）。 */
function RuleDrawer({ rule, onClose, onSaved }: RuleDrawerProps) {
  const titleId = useId();
  const severityId = useId();
  const numericId = useId();
  const closeRef = useRef<HTMLButtonElement>(null);

  const [draft, setDraft] = useState<RuleDraft>(() => draftFromRule(rule));
  const [fieldErrors, setFieldErrors] = useState<Partial<Record<NumericKey, string>>>({});
  const [saving, setSaving] = useState(false);
  const [feedback, setFeedback] = useState<{ tone: 'success' | 'error'; text: string } | null>(null);

  const numericApplies = numericFieldsApply(rule);
  const matchSummary = useMemo(() => matchRows(rule.match), [rule.match]);
  const keyRows = useMemo(
    () =>
      [
        rule.group_by?.length ? { label: 'group_by', values: rule.group_by } : null,
        rule.link_keys?.length ? { label: 'link_keys', values: rule.link_keys } : null,
      ].filter((row): row is { label: string; values: string[] } => row !== null),
    [rule.group_by, rule.link_keys],
  );
  const updatedAt =
    typeof rule.updated_at === 'string' && rule.updated_at ? formatUtc(rule.updated_at) : null;

  useEffect(() => {
    closeRef.current?.focus();
  }, []);

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        onClose();
      }
    };
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    document.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('keydown', onKeyDown);
      document.body.style.overflow = previousOverflow;
    };
  }, [onClose]);

  const save = async () => {
    const payload: RuleUpdatePayload = { enabled: draft.enabled, severity: draft.severity };
    const errors: Partial<Record<NumericKey, string>> = {};
    if (numericApplies) {
      for (const field of NUMERIC_FIELDS) {
        const text = draft[field.key].trim();
        if (text === '') continue; // 留空表示不覆写该参数，沿用 YAML 默认
        const range = `需为 ${field.min}–${field.max} 的整数`;
        if (!/^\d+$/.test(text)) {
          errors[field.key] = range;
          continue;
        }
        const value = Number.parseInt(text, 10);
        if (value < field.min || value > field.max) {
          errors[field.key] = range;
          continue;
        }
        payload[field.key] = value;
      }
    }
    setFieldErrors(errors);
    if (Object.keys(errors).length > 0) {
      setFeedback({ tone: 'error', text: '参数超出合法范围，请修正后再保存' });
      return;
    }

    setSaving(true);
    setFeedback(null);
    try {
      const updated = await updateRule(rule.rule_id, payload);
      onSaved(updated);
      setDraft(draftFromRule(updated));
      setFeedback({
        tone: 'success',
        text: `已保存 · ${new Date().toLocaleTimeString('zh-CN', { hour12: false })}`,
      });
    } catch (cause) {
      setFeedback({ tone: 'error', text: `保存失败：${describeError(cause)}` });
    } finally {
      setSaving(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-40 flex justify-end"
      role="dialog"
      aria-modal="true"
      aria-labelledby={titleId}
    >
      <div className="fixed inset-0 bg-black/60" onClick={onClose} aria-hidden="true" />

      <form
        onSubmit={(event) => {
          event.preventDefault();
          void save();
        }}
        className="relative z-10 flex h-full w-full max-w-[560px] flex-col border-l border-line bg-surface"
      >
        <header className="panel-head">
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <span className="mono text-[12px] text-ink-muted">{rule.rule_id}</span>
              <PlatformTag platform={rule.platform} />
            </div>
            <h2 id={titleId} className="panel-title mt-1">
              {rule.name}
            </h2>
            <div className="mt-2 flex flex-wrap items-center gap-1.5">
              <RiskDomainBadge riskDomain={rule.risk_domain} />
              <SeverityBadge severity={rule.severity} />
              <StageBadge stage={rule.stage} />
              <span className="chip">
                {RULE_TYPE_LABELS[rule.rule_type] ?? rule.rule_type} · {rule.rule_type}
              </span>
            </div>
            <p className="mt-2 text-[11px] text-ink-faint">
              {updatedAt
                ? `最近更新 ${updatedAt}（UTC）`
                : '尚未写入库内覆写，当前沿用 YAML 默认值'}
            </p>
          </div>
          <button
            ref={closeRef}
            type="button"
            onClick={onClose}
            aria-label="关闭抽屉"
            className="btn px-2 py-1"
          >
            <X className="h-3.5 w-3.5" aria-hidden="true" />
          </button>
        </header>

        <div className="min-h-0 flex-1 space-y-5 overflow-y-auto px-4 py-4">
          <section>
            <h3 className="eyebrow mb-1.5">规则描述</h3>
            <p className="text-[12px] leading-relaxed text-ink">
              <TemplateText text={rule.description} />
            </p>
          </section>

          <section>
            <h3 className="eyebrow mb-1.5">匹配条件 · match</h3>
            {matchSummary.length === 0 ? (
              <p className="rounded-md border border-dashed border-line px-3 py-3 text-[11px] text-ink-faint">
                该规则未声明 match 条件
              </p>
            ) : (
              <dl className="divide-y divide-line/60 rounded-md border border-line bg-canvas/60">
                {matchSummary.map((row) => (
                  <div key={row.label} className="flex items-start gap-3 px-3 py-2">
                    <dt className="mono w-44 shrink-0 text-[11px] text-ink-faint">{row.label}</dt>
                    <dd className="flex min-w-0 flex-1 flex-wrap gap-1">
                      {row.values.map((value) => (
                        <ValueChip key={value} value={value} />
                      ))}
                    </dd>
                  </div>
                ))}
              </dl>
            )}
          </section>

          {rule.sequence_rules && rule.sequence_rules.length > 0 ? (
            <section>
              <h3 className="eyebrow mb-1.5">关联阶段 · sequence_rules</h3>
              <ol className="space-y-1.5">
                {rule.sequence_rules.map((stage, index) => (
                  <li key={index} className="flex items-start gap-2">
                    <span className="mono mt-0.5 w-12 shrink-0 text-[11px] text-ink-faint">
                      阶段 {index + 1}
                    </span>
                    <div className="flex min-w-0 flex-1 flex-wrap gap-1">
                      {stage.rule_ids.map((ruleId) => (
                        <ValueChip key={ruleId} value={ruleId} />
                      ))}
                    </div>
                  </li>
                ))}
              </ol>
              {rule.min_stages_matched != null ? (
                <p className="mt-2 text-[11px] text-ink-faint">
                  至少命中 {rule.min_stages_matched} 个阶段才生成事件
                </p>
              ) : null}
            </section>
          ) : null}

          {keyRows.length > 0 ? (
            <section>
              <h3 className="eyebrow mb-1.5">聚合与关联键</h3>
              <dl className="divide-y divide-line/60 rounded-md border border-line bg-canvas/60">
                {keyRows.map((row) => (
                  <div key={row.label} className="flex items-start gap-3 px-3 py-2">
                    <dt className="mono w-44 shrink-0 text-[11px] text-ink-faint">{row.label}</dt>
                    <dd className="flex min-w-0 flex-1 flex-wrap gap-1">
                      {row.values.map((value) => (
                        <ValueChip key={value} value={value} />
                      ))}
                    </dd>
                  </div>
                ))}
              </dl>
            </section>
          ) : null}

          <section>
            <h3 className="eyebrow mb-1.5">内置处置建议 · remediation</h3>
            {rule.remediation.length === 0 ? (
              <p className="rounded-md border border-dashed border-line px-3 py-3 text-[11px] text-ink-faint">
                该规则未提供处置建议
              </p>
            ) : (
              <ol className="space-y-2">
                {rule.remediation.map((item, index) => (
                  <li
                    key={index}
                    className="flex items-start gap-2 text-[12px] leading-relaxed text-ink-muted"
                  >
                    <span className="mono mt-0.5 w-4 shrink-0 text-[11px] text-ink-faint">
                      {index + 1}.
                    </span>
                    <span className="min-w-0">
                      <TemplateText text={item} />
                    </span>
                  </li>
                ))}
              </ol>
            )}
          </section>

          <section>
            <h3 className="eyebrow mb-1.5">在线调参 · PATCH /api/v1/rules/{rule.rule_id}</h3>
            <div className="rounded-md border border-line bg-canvas/40 px-3 py-1">
              <div className="flex items-center justify-between gap-3 py-2.5">
                <div className="min-w-0">
                  <p className="text-[12px] text-ink">启用规则</p>
                  <p className="text-[11px] text-ink-faint">
                    停用后新事件不再触发该规则，历史告警与事件保留
                  </p>
                </div>
                <ToggleSwitch
                  checked={draft.enabled}
                  label="启用规则"
                  onChange={() => setDraft((previous) => ({ ...previous, enabled: !previous.enabled }))}
                />
              </div>

              <div className="flex items-center justify-between gap-3 border-t border-line/60 py-2.5">
                <label htmlFor={severityId} className="text-[12px] text-ink">
                  严重级别
                </label>
                <div className="relative">
                  <select
                    id={severityId}
                    value={draft.severity}
                    onChange={(event) =>
                      setDraft((previous) => ({
                        ...previous,
                        severity: event.target.value as Severity,
                      }))
                    }
                    className="field w-auto appearance-none py-1 pl-2.5 pr-7 text-[12px]"
                  >
                    {SEVERITY_ORDER.map((severity) => (
                      <option key={severity} value={severity}>
                        {SEVERITY_LABELS[severity]} · {severity}
                      </option>
                    ))}
                  </select>
                  <ChevronDown
                    className="pointer-events-none absolute right-2 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-ink-faint"
                    aria-hidden="true"
                  />
                </div>
              </div>

              {numericApplies ? (
                NUMERIC_FIELDS.map((field) => {
                  const fieldError = fieldErrors[field.key];
                  return (
                    <div key={field.key} className="border-t border-line/60 py-2.5">
                      <div className="flex items-center justify-between gap-3">
                        <label htmlFor={`${numericId}-${field.key}`} className="text-[12px] text-ink">
                          {field.label}
                        </label>
                        <div className="flex items-center gap-1.5">
                          <input
                            id={`${numericId}-${field.key}`}
                            type="text"
                            inputMode="numeric"
                            value={draft[field.key]}
                            aria-invalid={Boolean(fieldError)}
                            onChange={(event) =>
                              setDraft((previous) => ({
                                ...previous,
                                [field.key]: event.target.value.replace(/[^\d]/g, '').slice(0, 6),
                              }))
                            }
                            placeholder="未设置"
                            className="field mono w-28 px-2 py-1 text-right text-[12px]"
                          />
                          <span className="w-4 text-[11px] text-ink-faint">{field.unit}</span>
                        </div>
                      </div>
                      <p
                        className={cx(
                          'mt-1 text-[11px]',
                          fieldError ? 'text-rose-300' : 'text-ink-faint',
                        )}
                      >
                        {fieldError ?? `${field.hint}（合法范围 ${field.min}–${field.max}）`}
                      </p>
                    </div>
                  );
                })
              ) : (
                <p className="border-t border-line/60 py-2.5 text-[11px] text-ink-faint">
                  单条命中规则没有可调聚合参数，仅支持启停与严重级别调整
                </p>
              )}
            </div>
          </section>
        </div>

        <footer className="border-t border-line px-4 py-3">
          <div className="flex items-center justify-between gap-3">
            <div className="min-w-0 flex-1">
              {feedback ? (
                <p
                  role={feedback.tone === 'error' ? 'alert' : 'status'}
                  className={cx(
                    'flex items-start gap-1.5 text-[12px]',
                    feedback.tone === 'error' ? 'text-rose-300' : 'text-emerald-300',
                  )}
                >
                  {feedback.tone === 'error' ? (
                    <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                  ) : (
                    <Check className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                  )}
                  <span className="min-w-0">{feedback.text}</span>
                </p>
              ) : (
                <p className="text-[11px] text-ink-faint">
                  修改后点击保存，立即写入规则库并对后续检测生效
                </p>
              )}
            </div>
            <button type="submit" className="btn btn-primary" disabled={saving}>
              {saving ? '保存中…' : '保存'}
            </button>
          </div>
        </footer>
      </form>
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* 页面                                                                 */
/* ------------------------------------------------------------------ */

export function RulesPage() {
  const { dataVersion } = useSoc();

  const [rules, setRules] = useState<Rule[]>([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [loadedOnce, setLoadedOnce] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [refreshTick, setRefreshTick] = useState(0);

  const [domainFilter, setDomainFilter] = useState<RiskDomain | ''>('');
  const [typeFilter, setTypeFilter] = useState<RuleType | ''>('');
  const [keyword, setKeyword] = useState('');

  const [selectedRuleId, setSelectedRuleId] = useState<string | null>(null);
  const [pendingIds, setPendingIds] = useState<string[]>([]);
  const [notice, setNotice] = useState<{ tone: 'error' | 'success'; text: string } | null>(null);

  const requestIdRef = useRef(0);
  const lastFetchAtRef = useRef(0);
  const throttleTimerRef = useRef<number | null>(null);

  const fetchRules = useCallback(async () => {
    const requestId = ++requestIdRef.current;
    lastFetchAtRef.current = Date.now();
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

  const openDrawer = useCallback((ruleId: string) => {
    setSelectedRuleId(ruleId);
  }, []);

  const closeDrawer = useCallback(() => {
    setSelectedRuleId(null);
  }, []);

  const applyRule = useCallback((updated: Rule) => {
    setRules((previous) =>
      previous.map((item) => (item.rule_id === updated.rule_id ? updated : item)),
    );
  }, []);

  /* 即时启停：先乐观更新界面，失败则回滚到原值并在表格上方给出原因。 */
  const toggleRule = useCallback(async (rule: Rule) => {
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
  }, [applyRule]);

  const statItems: { label: string; value: number; hint: string; dot?: string }[] = [
    { label: '总规则数', value: stats.total, hint: 'rules 表 + YAML' },
    { label: '已启用', value: stats.enabled, hint: 'enabled = true' },
    {
      label: '安全域规则',
      value: stats.security,
      hint: 'risk_domain = security',
      dot: 'bg-security-critical',
    },
    {
      label: '隐私域规则',
      value: stats.privacy,
      hint: 'risk_domain = privacy',
      dot: 'bg-privacy-sensitive',
    },
    { label: '跨源关联规则', value: stats.correlation, hint: 'rule_type = correlation' },
    { label: 'Android 契约规则', value: stats.android, hint: 'platform = android（二期）' },
  ];

  const showSkeleton = loading && !loadedOnce;

  let body: ReactNode;
  if (showSkeleton) {
    body = Array.from({ length: 8 }, (_, index) => (
      <tr key={`skeleton-${index}`} className="border-b border-line/40">
        {Array.from({ length: 10 }, (_, cell) => (
          <td key={cell} className="px-3 py-2.5">
            <span
              className={cx(
                'block h-2.5 animate-pulse rounded-sm bg-surface-raised',
                cell === 0 ? 'w-14' : cell === 1 ? 'w-40' : 'w-16',
              )}
            />
          </td>
        ))}
      </tr>
    ));
  } else if (visibleRules.length === 0) {
    body = (
      <tr>
        <td colSpan={10} className="px-4 py-10">
          <div className="mx-auto flex max-w-md flex-col items-center gap-2 text-center">
            {hasActiveFilters ? (
              <>
                <p className="text-[12px] text-ink-muted">无匹配规则</p>
                <p className="text-[11px] text-ink-faint">
                  关键字同时匹配规则 ID、名称、描述与攻击阶段
                </p>
                <button type="button" onClick={resetFilters} className="btn mt-1">
                  <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                  重置筛选
                </button>
              </>
            ) : (
              <>
                <p className="text-[12px] text-ink-muted">规则库为空</p>
                <p className="text-[11px] text-ink-faint">
                  规则来自后端 rules 目录下的 YAML 定义，请确认服务已加载规则库
                </p>
              </>
            )}
          </div>
        </td>
      </tr>
    );
  } else {
    body = visibleRules.map((rule) => (
      <RuleRow
        key={rule.rule_id}
        rule={rule}
        pending={pendingIds.includes(rule.rule_id)}
        selected={rule.rule_id === selectedRuleId}
        onToggle={(target) => void toggleRule(target)}
        onOpen={openDrawer}
      />
    ));
  }

  return (
    <div className="space-y-3">
      {/* 统计条 */}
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
              <p className="mono mt-2 truncate text-[10px] text-ink-faint" title={item.hint}>
                {item.hint}
              </p>
            </div>
          ))}
        </div>
      </section>

      {/* 筛选栏 */}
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

      {/* 规则清单 */}
      <section className="panel flex min-w-0 flex-col" aria-label="检测规则清单">
        <header className="panel-head">
          <div className="min-w-0">
            <h2 className="panel-title">检测规则清单</h2>
            <p className="panel-note">
              GET /api/v1/rules · 启停与参数微调写入库内覆写 · hit_count 取自告警表实时统计
            </p>
          </div>
          <div className="flex shrink-0 items-center gap-2">
            {refreshing ? (
              <span
                className="mono flex items-center gap-1.5 text-[11px] text-ink-faint"
                aria-live="polite"
              >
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
            className="flex items-start gap-2 border-b border-line bg-security-critical/5 px-4 py-2.5 text-[12px] text-rose-300"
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
              notice.tone === 'error' ? 'bg-security-critical/5 text-rose-300' : 'text-emerald-300',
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

        <div className="overflow-x-auto">
          <table className="w-full min-w-[1160px] border-collapse">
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
                  严重级别
                </th>
                <th scope="col" className="table-head">
                  规则类型
                </th>
                <th scope="col" className="table-head">
                  攻击阶段
                </th>
                <th scope="col" className="table-head text-right">
                  累计命中
                </th>
                <th scope="col" className="table-head">
                  启用
                </th>
                <th scope="col" className="table-head text-right">
                  操作
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line/60">{body}</tbody>
          </table>
        </div>
      </section>

      {selectedRule ? (
        <RuleDrawer rule={selectedRule} onClose={closeDrawer} onSaved={applyRule} />
      ) : null}
    </div>
  );
}
