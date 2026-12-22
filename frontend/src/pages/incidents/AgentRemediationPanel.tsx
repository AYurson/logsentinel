import { CheckCircle2, ShieldAlert } from 'lucide-react';
import { CopyButton } from '../../components/ui/CopyButton';
import { cx, formatUtcFull } from '../../lib/format';
import type { AgentRemediation, RemediationPriority } from '../../types/api';

const PRIORITY_META: Record<RemediationPriority, { label: string; tone: string; dot: string }> = {
  immediate: {
    label: '立即处理',
    tone: 'border-security-critical/40 bg-security-critical/10 text-fg-critical',
    dot: 'bg-security-critical',
  },
  high: {
    label: '高优先',
    tone: 'border-security-high/40 bg-security-high/10 text-fg-high',
    dot: 'bg-security-high',
  },
  medium: {
    label: '中优先',
    tone: 'border-caution/40 bg-caution/10 text-fg-caution',
    dot: 'bg-caution',
  },
  low: {
    label: '低优先',
    tone: 'border-info/40 bg-info/10 text-fg-info',
    dot: 'bg-info',
  },
};

export interface AgentRemediationPanelProps {
  remediations: AgentRemediation[];
}

export function AgentRemediationPanel({ remediations }: AgentRemediationPanelProps) {
  if (remediations.length === 0) return null;

  return (
    <section className="panel" aria-label="外部 Agent 修复建议">
      <div className="panel-head flex-wrap">
        <div className="flex flex-wrap items-center gap-2">
          <h3 className="panel-title">外部 Agent 修复建议</h3>
          <span className="chip">{remediations.length}</span>
        </div>
      </div>

      <div className="divide-y divide-line">
        {remediations.map((item) => {
          const priority = PRIORITY_META[item.priority] ?? PRIORITY_META.high;
          return (
            <article key={item.remediation_id} className="space-y-3 px-4 py-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <span
                    className={cx(
                      'badge-shell inline-flex items-center gap-1.5 whitespace-nowrap rounded border px-1.5 py-0.5 text-[11px] font-medium leading-none',
                      priority.tone,
                    )}
                  >
                    <span className={cx('h-1.5 w-1.5 rounded-full', priority.dot)} aria-hidden="true" />
                    {priority.label}
                  </span>
                  <span className="chip">MCP · {item.agent_name}</span>
                </div>
                <time className="mono text-[11px] text-ink-faint">
                  {formatUtcFull(item.created_at)} UTC
                </time>
              </div>

              <p className="text-[13px] leading-relaxed text-ink [overflow-wrap:anywhere]">
                {item.summary}
              </p>

              <ol className="space-y-3 pl-5 list-decimal text-[13px] text-ink">
                {item.steps.map((step, index) => (
                  <li key={`${item.remediation_id}-step-${index}`} className="space-y-1.5 pl-1">
                    <div className="font-medium text-ink">{step.title}</div>
                    {step.detail ? (
                      <p className="text-[12px] leading-relaxed text-ink-muted [overflow-wrap:anywhere]">
                        {step.detail}
                      </p>
                    ) : null}
                    {step.command ? (
                      <div className="rounded-md border border-line bg-surface-sunken px-3 py-2">
                        <div className="mb-1 flex items-center justify-between gap-2">
                          <span className="mono text-[11px] text-ink-faint">command</span>
                          <CopyButton text={step.command} label="复制" />
                        </div>
                        <pre className="mono overflow-x-auto whitespace-pre-wrap text-[12px] text-ink [overflow-wrap:anywhere]">
                          {step.command}
                        </pre>
                      </div>
                    ) : null}
                    {step.risk_note ? (
                      <p className="flex items-start gap-1.5 text-[12px] text-fg-caution [overflow-wrap:anywhere]">
                        <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                        <span>风险提示：{step.risk_note}</span>
                      </p>
                    ) : null}
                  </li>
                ))}
              </ol>

              {item.verification_steps.length > 0 ? (
                <div className="rounded-md border border-line bg-surface-sunken/70 px-3 py-2.5">
                  <div className="mb-1.5 text-[11px] font-medium text-ink-muted">验证步骤</div>
                  <ul className="space-y-1 text-[12px] text-ink-muted">
                    {item.verification_steps.map((verify, index) => (
                      <li
                        key={`${item.remediation_id}-verify-${index}`}
                        className="flex items-start gap-1.5 [overflow-wrap:anywhere]"
                      >
                        <CheckCircle2
                          className="mt-0.5 h-3.5 w-3.5 shrink-0 text-fg-baseline"
                          aria-hidden="true"
                        />
                        <span>{verify}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              ) : null}
            </article>
          );
        })}
      </div>
    </section>
  );
}
