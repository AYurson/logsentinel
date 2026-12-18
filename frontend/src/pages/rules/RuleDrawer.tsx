import { useEffect, useId, useMemo, useRef, useState } from 'react';
import { AlertTriangle, Check, ChevronDown, X } from 'lucide-react';
import { updateRule } from '../../api/client';
import {
  RiskDomainBadge,
  SEVERITY_LABELS,
  SeverityBadge,
  StageBadge,
} from '../../components/soc/Badges';
import { cx, describeError, formatUtcClock, formatUtcFull } from '../../lib/format';
import type { Rule, RuleMatch, RuleUpdatePayload, Severity } from '../../types/api';
import { SEVERITY_ORDER } from '../../types/api';
import { PlatformTag, RULE_TYPE_LABELS, ToggleSwitch } from './RuleRow';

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

function numericFieldsApply(rule: Rule): boolean {
  return rule.rule_type === 'threshold' || rule.rule_type === 'sequence' || rule.rule_type === 'correlation';
}

function toList(value: string | string[] | undefined | null): string[] {
  if (value == null) return [];
  return Array.isArray(value) ? value : [value];
}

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

function ValueChip({ value }: { value: string }) {
  return (
    <span className="mono [overflow-wrap:anywhere] rounded border border-line bg-surface-raised/70 px-1.5 py-0.5 text-[11px] leading-tight text-ink-muted">
      {value}
    </span>
  );
}

export interface RuleDrawerProps {
  rule: Rule;
  onClose: () => void;
  onSaved: (updated: Rule) => void;
}

export function RuleDrawer({ rule, onClose, onSaved }: RuleDrawerProps) {
  const titleId = useId();
  const severityId = useId();
  const numericId = useId();
  const drawerRef = useRef<HTMLFormElement>(null);
  const closeRef = useRef<HTMLButtonElement>(null);
  const openerRef = useRef<HTMLElement | null>(null);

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
    typeof rule.updated_at === 'string' && rule.updated_at ? formatUtcFull(rule.updated_at) : null;

  useEffect(() => {
    openerRef.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    closeRef.current?.focus();

    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';

    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        onClose();
        return;
      }
      if (event.key !== 'Tab' || !drawerRef.current) return;
      const focusables = Array.from(
        drawerRef.current.querySelectorAll<HTMLElement>(
          'button:not([disabled]), input:not([disabled]), select:not([disabled])',
        ),
      );
      if (focusables.length === 0) return;
      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    };

    document.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('keydown', onKeyDown);
      document.body.style.overflow = prevOverflow;
      openerRef.current?.focus();
    };
  }, [onClose]);

  const save = async () => {
    const payload: RuleUpdatePayload = { enabled: draft.enabled, severity: draft.severity };
    const errors: Partial<Record<NumericKey, string>> = {};
    if (numericApplies) {
      for (const field of NUMERIC_FIELDS) {
        const text = draft[field.key].trim();
        if (text === '') continue;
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
        text: `已保存 · ${formatUtcClock(new Date().toISOString())} UTC`,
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
      <div className="fixed inset-0 bg-black/60 dark:bg-black/50 dark:backdrop-blur-md" onClick={onClose} aria-hidden="true" />

      <form
        ref={drawerRef}
        onSubmit={(event) => {
          event.preventDefault();
          void save();
        }}
        className="glass-overlay relative z-10 flex h-full w-full max-w-[560px] flex-col border-l border-line bg-surface"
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
                ? `最近更新 ${updatedAt} UTC`
                : '沿用 YAML 默认配置'}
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
            <h3 className="mb-1.5 text-[12px] font-medium text-ink">规则描述</h3>
            <p className="text-[12px] leading-relaxed text-ink-muted">
              <TemplateText text={rule.description} />
            </p>
          </section>

          <section>
            <h3 className="mb-1.5 text-[12px] font-medium text-ink">匹配条件（match）</h3>
            {matchSummary.length === 0 ? (
              <p className="rounded-md border border-dashed border-line px-3 py-3 text-[11px] text-ink-faint">
                该规则未声明 match 条件
              </p>
            ) : (
              <dl className="divide-y divide-line/60 rounded-md border border-line bg-canvas/60">
                {matchSummary.map((row) => (
                  <div key={row.label} className="flex flex-col gap-1.5 px-3 py-2 sm:flex-row sm:items-start sm:gap-3">
                    <dt className="mono shrink-0 text-[11px] text-ink-faint sm:w-40">{row.label}</dt>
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
              <h3 className="mb-1.5 text-[12px] font-medium text-ink">关联阶段（sequence_rules）</h3>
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
              <h3 className="mb-1.5 text-[12px] font-medium text-ink">聚合与关联键</h3>
              <dl className="divide-y divide-line/60 rounded-md border border-line bg-canvas/60">
                {keyRows.map((row) => (
                  <div key={row.label} className="flex flex-col gap-1.5 px-3 py-2 sm:flex-row sm:items-start sm:gap-3">
                    <dt className="mono shrink-0 text-[11px] text-ink-faint sm:w-40">{row.label}</dt>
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
            <h3 className="mb-1.5 text-[12px] font-medium text-ink">内置处置建议</h3>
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
            <h3 className="mb-1.5 text-[12px] font-medium text-ink">在线调参</h3>
            <div className="rounded-md border border-line bg-canvas/40 px-3 py-1">
              <div className="flex items-center justify-between gap-3 py-2.5">
                <div className="min-w-0">
                  <p className="text-[12px] text-ink">启用规则</p>
                  <p className="text-[11px] text-ink-faint">
                    停用后新事件不再触发，历史告警与事件保留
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
                    className="field field-select w-auto py-1 pl-2.5 pr-6 text-[12px]"
                  >
                    {SEVERITY_ORDER.map((severity) => (
                      <option key={severity} value={severity}>
                        {SEVERITY_LABELS[severity]} · {severity}
                      </option>
                    ))}
                  </select>
                  <ChevronDown
                    className="pointer-events-none absolute right-2 top-1/2 hidden h-3.5 w-3.5 -translate-y-1/2 text-ink-faint"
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
                            className="field mono w-24 px-2 py-1 text-right text-[12px]"
                          />
                          <span className="w-4 text-[11px] text-ink-faint">{field.unit}</span>
                        </div>
                      </div>
                      <p
                        className={cx(
                          'mt-1 text-[11px]',
                          fieldError ? 'text-fg-critical' : 'text-ink-faint',
                        )}
                      >
                        {fieldError ?? `${field.hint}（${field.min}–${field.max}）`}
                      </p>
                    </div>
                  );
                })
              ) : (
                <p className="border-t border-line/60 py-2.5 text-[11px] text-ink-faint">
                  单条命中规则无聚合参数，仅支持启停与严重级别调整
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
                  aria-live="polite"
                  className={cx(
                    'flex items-start gap-1.5 text-[12px]',
                    feedback.tone === 'error' ? 'text-fg-critical' : 'text-fg-baseline',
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
                <p className="text-[11px] text-ink-faint">修改后点击保存即刻对后续检测生效</p>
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
