import { Waypoints } from 'lucide-react';
import type { AttackChainStep, Severity } from '../../types/api';
import { RISK_DOMAIN_LABELS, SEVERITY_LABELS, SourceTypeBadge, StageBadge } from './Badges';

/* ------------------------------------------------------------------ */
/* 跨日志攻击链时间线                                                    */
/* ------------------------------------------------------------------ */

/*
 * 设计要点：
 * - 左侧 1px 竖轨串联各步，圆点按「风险域 + 级别」着色：安全威胁走红 / 橙 / 琥珀，
 *   隐私侵犯走洋红 / 紫，正常基线走绿；级别只影响同一风险域内的深浅，不跨域混用。
 * - 每步首行是等宽技术元信息（UTC 时间精确到秒、攻击阶段、日志来源、规则 ID），
 *   主体是告警标题与「主机 · 主体 → 目标」等宽路径摘要。
 * - 选中态：左侧 2px 语义色边界 + 抬升表面（bg-surface-raised），不叠加发光与阴影。
 */

type ClassValue = string | false | null | undefined;

function cx(...parts: ClassValue[]): string {
  return parts.filter((part): part is string => typeof part === 'string' && part.length > 0).join(' ');
}

/** 安全威胁域内按级别取色；隐私域与基线域在 dotClassOf 中单独处理。 */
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

/* ------------------------------------------------------------------ */
/* 时间格式化：后端统一 ISO-8601 UTC，统一按 UTC 展示                     */
/* ------------------------------------------------------------------ */

const ISO_OFFSET = /(?:Z|[+-]\d{2}:?\d{2})$/i;

function pad2(value: number): string {
  return String(value).padStart(2, '0');
}

function parseUtc(timestamp: string): Date | null {
  const raw = typeof timestamp === 'string' ? timestamp.trim() : '';
  if (!raw) return null;
  // 缺省时区后缀时按 UTC 解析，避免浏览器本地时区把链路时间整体偏移
  const date = new Date(ISO_OFFSET.test(raw) ? raw : `${raw}Z`);
  return Number.isNaN(date.getTime()) ? null : date;
}

function formatUtc(timestamp: string): { date: string; time: string } {
  const parsed = parseUtc(timestamp);
  if (!parsed) return { date: '--', time: typeof timestamp === 'string' ? timestamp : '' };
  return {
    date: `${parsed.getUTCFullYear()}-${pad2(parsed.getUTCMonth() + 1)}-${pad2(parsed.getUTCDate())}`,
    time: `${pad2(parsed.getUTCHours())}:${pad2(parsed.getUTCMinutes())}:${pad2(parsed.getUTCSeconds())}`,
  };
}

/* ------------------------------------------------------------------ */
/* 单步                                                                 */
/* ------------------------------------------------------------------ */

interface TimelineRowProps {
  step: AttackChainStep;
  index: number;
  isLast: boolean;
  active: boolean;
  onSelect?: (step: AttackChainStep) => void;
}

function TimelineRow({ step, index, isLast, active, onSelect }: TimelineRowProps) {
  const dotClass = dotClassOf(step);
  const dotTitle = `${RISK_DOMAIN_LABELS[step.risk_domain] ?? step.risk_domain} · ${
    SEVERITY_LABELS[step.severity] ?? step.severity
  }`;
  const { date, time } = formatUtc(step.timestamp);
  const actor = step.actor?.trim() || '—';
  const target = step.target?.trim() || '—';
  const summaryTitle = `${step.host} · ${actor} → ${target}`;
  const eventCount = step.event_ids.length;

  const rowClass = cx(
    'group relative flex w-full items-stretch gap-3 rounded-md px-2 text-left transition-colors',
    active ? 'bg-surface-raised' : onSelect && 'hover:bg-surface-raised/60',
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
              index === 0 ? 'top-[16px]' : 'top-0',
            )}
            aria-hidden="true"
          />
        ) : null}
        <span
          className={cx('relative mt-[12px] h-2 w-2 flex-none rounded-full', dotClass)}
          title={dotTitle}
        />
      </span>
      <span className="min-w-0 flex-1 py-2">
        <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
          <time className="mono text-[11px] text-ink-faint" dateTime={step.timestamp} title="UTC 时间">
            {date} <span className="text-ink">{time}</span>
          </time>
          <StageBadge stage={step.stage} />
          <SourceTypeBadge sourceType={step.source_type} />
          <span className="mono text-[11px] text-ink-muted" title={`规则 ID：${step.rule_id}`}>
            {step.rule_id}
          </span>
          <span className="ml-auto mono text-[11px] text-ink-faint" title="该告警聚合的原始事件数">
            {eventCount} 事件
          </span>
        </span>
        <span className="mt-1 block truncate text-[13px] font-medium text-ink" title={step.title}>
          {step.title}
        </span>
        <span
          className="mt-0.5 flex items-center gap-1.5 mono text-[11px] text-ink-muted"
          title={summaryTitle}
        >
          <span className="max-w-[36%] truncate text-ink-faint">{step.host}</span>
          <span className="text-ink-faint" aria-hidden="true">
            ·
          </span>
          <span className="max-w-[36%] truncate">{actor}</span>
          <span className="text-ink-faint" aria-hidden="true">
            →
          </span>
          <span className="min-w-0 flex-1 truncate">{target}</span>
        </span>
      </span>
    </>
  );

  return (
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
  );
}

/* ------------------------------------------------------------------ */
/* 时间线                                                               */
/* ------------------------------------------------------------------ */

export interface AttackTimelineProps {
  /** 按时间升序排列的攻击链步骤（后端已排序，前端不再重排） */
  steps: AttackChainStep[];
  /** 当前选中的告警 ID，用于与右侧日志证据联动高亮 */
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
      <div className="mb-1 flex items-center justify-between gap-2 px-2">
        <span className="eyebrow">Attack Chain · {steps.length} Steps</span>
        <span className="eyebrow">UTC</span>
      </div>
      <ol className="flex flex-col">
        {steps.map((step, index) => (
          <TimelineRow
            key={step.alert_id}
            step={step}
            index={index}
            isLast={index === steps.length - 1}
            active={step.alert_id === activeAlertId}
            onSelect={onSelectAlert}
          />
        ))}
      </ol>
    </div>
  );
}
