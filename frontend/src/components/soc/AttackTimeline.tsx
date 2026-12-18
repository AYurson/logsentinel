import { Waypoints } from 'lucide-react';
import { cx, formatSecondsText, formatUtcParts, parseUtc } from '../../lib/format';
import type { AttackChainStep, Severity } from '../../types/api';
import { RISK_DOMAIN_LABELS, SEVERITY_LABELS, SourceTypeBadge, StageBadge } from './Badges';

const SECURITY_DOT: Record<Severity, string> = {
  critical: 'bg-security-critical',
  high: 'bg-security-high',
  medium: 'bg-caution',
  low: 'bg-info',
  info: 'bg-ink-faint',
};

function dotClassOf(step: AttackChainStep): string {
  if (step.risk_domain === 'privacy') {
    return step.severity === 'critical' || step.severity === 'high'
      ? 'bg-privacy-magenta'
      : 'bg-privacy-sensitive';
  }
  if (step.risk_domain === 'neutral') return 'bg-baseline';
  return SECURITY_DOT[step.severity] ?? 'bg-ink-faint';
}

function gapSecondsBetween(prevIso: string, currIso: string): number {
  const prev = parseUtc(prevIso);
  const curr = parseUtc(currIso);
  if (!prev || !curr) return 0;
  return Math.max(0, Math.round((curr.getTime() - prev.getTime()) / 1000));
}

interface TimelineRowProps {
  step: AttackChainStep;
  showDate: boolean;
  gapSeconds: number;
  isFirst: boolean;
  isLast: boolean;
  active: boolean;
  onSelect?: (step: AttackChainStep) => void;
}

function TimelineRow({
  step,
  showDate,
  gapSeconds,
  isFirst,
  isLast,
  active,
  onSelect,
}: TimelineRowProps) {
  const dotClass = dotClassOf(step);
  const dotTitle = `${RISK_DOMAIN_LABELS[step.risk_domain] ?? step.risk_domain} · ${
    SEVERITY_LABELS[step.severity] ?? step.severity
  }`;
  const { date, time } = formatUtcParts(step.timestamp);
  const actor = step.actor?.trim() || '—';
  const target = step.target?.trim() || '—';
  const summaryTitle = `${step.host} · ${actor} → ${target}`;
  const eventCount = step.event_ids.length;

  const rowClass = cx(
    'group relative flex w-full items-stretch gap-3 rounded-md px-2 text-left transition-colors',
    active ? 'bg-surface-raised dark:bg-info/[.18]' : onSelect && 'hover:bg-surface-raised/60 dark:hover:bg-white/[.06]',
  );

  const content = (
    <>
      {active ? (
        <span
          className={cx('absolute bottom-1.5 left-0 top-1.5 w-[2px] rounded-full', dotClass)}
          aria-hidden="true"
        />
      ) : null}
      <span className="relative flex w-4 flex-none justify-center">
        {!isLast ? (
          <span
            className={cx(
              'absolute bottom-0 left-1/2 w-px -translate-x-1/2 bg-line',
              isFirst ? 'top-[18px]' : 'top-0',
            )}
            aria-hidden="true"
          />
        ) : null}
        <span
          className={cx('relative mt-[14px] h-2 w-2 flex-none rounded-full', dotClass)}
          title={dotTitle}
        />
      </span>
      <span className="min-w-0 flex-1 py-2">
        <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
          <time
            className="mono text-[11px] text-ink-faint"
            dateTime={step.timestamp}
            title={`${date} ${time} UTC`}
          >
            {showDate ? <span className="mr-1">{date}</span> : null}
            <span className="text-ink">{time}</span>
          </time>
          <StageBadge stage={step.stage} />
          <SourceTypeBadge sourceType={step.source_type} />
          <span className="mono text-[11px] text-ink-muted" title={`规则 ID：${step.rule_id}`}>
            {step.rule_id}
          </span>
          <span className="mono ml-auto text-[11px] text-ink-faint" title="该告警聚合的原始事件数">
            {eventCount} 事件
          </span>
        </span>
        <span className="mt-1 block truncate text-[13px] font-medium text-ink" title={step.title}>
          {step.title}
        </span>
        <span
          className="mono mt-0.5 flex flex-col gap-0.5 text-[11px] text-ink-muted sm:flex-row sm:items-center sm:gap-1.5"
          title={summaryTitle}
        >
          <span className="truncate text-ink-faint sm:max-w-[28%]">{step.host}</span>
          <span className="hidden text-ink-faint sm:inline" aria-hidden="true">
            ·
          </span>
          <span className="flex min-w-0 flex-1 items-center gap-1.5">
            <span className="max-w-[44%] truncate">{actor}</span>
            <span className="text-ink-faint" aria-hidden="true">
              →
            </span>
            <span className="min-w-0 flex-1 truncate">{target}</span>
          </span>
        </span>
      </span>
    </>
  );

  return (
    <>
      {gapSeconds > 60 ? (
        <li className="flex items-center gap-3 px-2 py-0.5" aria-hidden="true">
          <span className="relative flex w-4 flex-none justify-center py-2">
            <span className="h-full border-l border-dashed border-line-strong" />
          </span>
          <span className="mono text-[11px] text-ink-faint">
            间隔 {formatSecondsText(gapSeconds)}
          </span>
        </li>
      ) : null}
      <li className="relative">
        {onSelect ? (
          <button
            type="button"
            className={rowClass}
            aria-current={active ? 'true' : undefined}
            onClick={() => onSelect(step)}
          >
            {content}
          </button>
        ) : (
          <div className={rowClass}>{content}</div>
        )}
      </li>
    </>
  );
}

export interface AttackTimelineProps {
  steps: AttackChainStep[];
  activeAlertId?: string | null;
  onSelectAlert?: (step: AttackChainStep) => void;
  className?: string;
}

export function AttackTimeline({
  steps,
  activeAlertId,
  onSelectAlert,
  className,
}: AttackTimelineProps) {
  if (steps.length === 0) {
    return (
      <div
        className={cx(
          'flex flex-col items-center justify-center gap-2 px-6 py-10 text-center',
          className,
        )}
      >
        <Waypoints className="h-5 w-5 text-ink-faint" aria-hidden="true" />
        <p className="text-[13px] text-ink-muted">暂无攻击链步骤</p>
        <p className="max-w-sm text-[11px] leading-relaxed text-ink-faint">
          该事件尚未关联到可串联的跨日志告警，链路为空。
        </p>
      </div>
    );
  }

  return (
    <div className={className}>
      <div className="mb-1 flex items-center justify-between gap-2 px-2 text-[11px] text-ink-faint">
        <span>共 {steps.length} 步跨日志链路</span>
        <span className="mono">时间均按 UTC 展示</span>
      </div>
      <ol className="flex flex-col">
        {steps.map((step, index) => {
          const prev = index > 0 ? steps[index - 1] : null;
          const prevDate = prev ? formatUtcParts(prev.timestamp).date : null;
          const currDate = formatUtcParts(step.timestamp).date;
          const showDate = index === 0 || currDate !== prevDate;
          const gapSeconds = prev ? gapSecondsBetween(prev.timestamp, step.timestamp) : 0;

          return (
            <TimelineRow
              key={step.alert_id}
              step={step}
              showDate={showDate}
              gapSeconds={gapSeconds}
              isFirst={index === 0}
              isLast={index === steps.length - 1}
              active={step.alert_id === activeAlertId}
              onSelect={onSelectAlert}
            />
          );
        })}
      </ol>
    </div>
  );
}
