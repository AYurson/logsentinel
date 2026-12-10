import type { ReactNode } from 'react';
import { cx } from '../../lib/format';
import type {
  AnalysisSource,
  AttackStage,
  GraphNodeCategory,
  IncidentStatus,
  LlmCapability,
  LlmConfigSource,
  RiskDomain,
  Severity,
  SourceType,
} from '../../types/api';

/* ------------------------------------------------------------------ */
/* 视觉约定                                                             */
/* ------------------------------------------------------------------ */

/*
 * 全站徽章统一「1px 细边框 + 微透明底色 + 语义色圆点」，严禁纯色实心块：
 * - 边框与圆点使用语义令牌原色，文本统一走 tailwind.config.ts 的 `fg.*` 高对比前景令牌；
 * - 圆点只出现在「状态类」徽章（级别 / 风险域 / 处置状态），
 *   技术分类类（来源类型 / 攻击阶段）不加圆点，避免色点噪声。
 */

const BADGE_BASE =
  'badge-shell inline-flex items-center gap-1.5 whitespace-nowrap rounded border px-1.5 py-0.5 text-[11px] font-medium leading-none';

const DOT_BASE = 'h-1.5 w-1.5 flex-none rounded-full';

interface BadgeShellProps {
  tone: string;
  dot?: string;
  title?: string;
  className?: string;
  children: ReactNode;
}

function BadgeShell({ tone, dot, title, className, children }: BadgeShellProps) {
  return (
    <span className={cx(BADGE_BASE, tone, className)} title={title}>
      {dot ? <span className={cx(DOT_BASE, dot)} aria-hidden="true" /> : null}
      {children}
    </span>
  );
}

interface Tone {
  label: string;
  tone: string;
  dot: string;
}

const FALLBACK_TONE: Tone = {
  label: '未知',
  tone: 'border-line-strong bg-surface-raised text-ink-muted',
  dot: 'bg-ink-faint',
};

function toneOf(map: Record<string, Tone>, key: string | null | undefined): Tone {
  if (key == null) return FALLBACK_TONE;
  return map[key] ?? { ...FALLBACK_TONE, label: key };
}

/* ------------------------------------------------------------------ */
/* 严重级别                                                             */
/* ------------------------------------------------------------------ */

export const SEVERITY_LABELS: Record<Severity, string> = {
  critical: '危急',
  high: '高危',
  medium: '中危',
  low: '低危',
  info: '信息',
};

const SEVERITY_TONES: Record<Severity, Tone> = {
  critical: {
    label: SEVERITY_LABELS.critical,
    tone: 'border-security-critical/40 bg-security-critical/10 text-fg-critical',
    dot: 'bg-security-critical',
  },
  high: {
    label: SEVERITY_LABELS.high,
    tone: 'border-security-high/40 bg-security-high/10 text-fg-high',
    dot: 'bg-security-high',
  },
  medium: {
    label: SEVERITY_LABELS.medium,
    tone: 'border-caution/40 bg-caution/10 text-fg-caution',
    dot: 'bg-caution',
  },
  low: {
    label: SEVERITY_LABELS.low,
    tone: 'border-info/40 bg-info/10 text-fg-info',
    dot: 'bg-info',
  },
  info: {
    label: SEVERITY_LABELS.info,
    tone: 'border-ink-faint/40 bg-ink-faint/10 text-ink-muted',
    dot: 'bg-ink-faint',
  },
};

export function SeverityBadge({ severity, className }: { severity: Severity; className?: string }) {
  const { label, tone, dot } = toneOf(SEVERITY_TONES, severity);
  return (
    <BadgeShell
      tone={tone}
      dot={dot}
      className={cx(`badge-sev-${severity}`, className)}
      title={`严重级别：${label}`}
    >
      {label}
    </BadgeShell>
  );
}

/* ------------------------------------------------------------------ */
/* 风险域                                                               */
/* ------------------------------------------------------------------ */

export const RISK_DOMAIN_LABELS: Record<RiskDomain, string> = {
  security: '安全威胁',
  privacy: '隐私侵犯',
  neutral: '正常基线',
};

const RISK_DOMAIN_TONES: Record<RiskDomain, Tone> = {
  security: {
    label: RISK_DOMAIN_LABELS.security,
    tone: 'border-security-critical/40 bg-security-critical/10 text-fg-critical',
    dot: 'bg-security-critical',
  },
  privacy: {
    label: RISK_DOMAIN_LABELS.privacy,
    tone: 'border-privacy-sensitive/40 bg-privacy-sensitive/10 text-fg-sensitive',
    dot: 'bg-privacy-sensitive',
  },
  neutral: {
    label: RISK_DOMAIN_LABELS.neutral,
    tone: 'border-baseline/40 bg-baseline/10 text-fg-baseline',
    dot: 'bg-baseline',
  },
};

export function RiskDomainBadge({ riskDomain, className }: { riskDomain: RiskDomain; className?: string }) {
  const { label, tone, dot } = toneOf(RISK_DOMAIN_TONES, riskDomain);
  return (
    <BadgeShell
      tone={tone}
      dot={dot}
      className={cx(`badge-domain-${riskDomain}`, className)}
      title={`风险域：${label}`}
    >
      {label}
    </BadgeShell>
  );
}

/* ------------------------------------------------------------------ */
/* 事件处置状态                                                         */
/* ------------------------------------------------------------------ */

export const INCIDENT_STATUS_LABELS: Record<IncidentStatus, string> = {
  open: '待处置',
  investigating: '调查中',
  confirmed: '已确认',
  false_positive: '误报',
  resolved: '已处置',
};

const INCIDENT_STATUS_TONES: Record<IncidentStatus, Tone> = {
  open: {
    label: INCIDENT_STATUS_LABELS.open,
    tone: 'border-caution/40 bg-caution/10 text-fg-caution',
    dot: 'bg-caution',
  },
  investigating: {
    label: INCIDENT_STATUS_LABELS.investigating,
    tone: 'border-info/40 bg-info/10 text-fg-info',
    dot: 'bg-info',
  },
  confirmed: {
    label: INCIDENT_STATUS_LABELS.confirmed,
    tone: 'border-security-critical/40 bg-security-critical/10 text-fg-critical',
    dot: 'bg-security-critical',
  },
  false_positive: {
    label: INCIDENT_STATUS_LABELS.false_positive,
    tone: 'border-line-strong bg-surface-raised text-ink-muted',
    dot: 'bg-ink-faint',
  },
  resolved: {
    label: INCIDENT_STATUS_LABELS.resolved,
    tone: 'border-baseline/40 bg-baseline/10 text-fg-baseline',
    dot: 'bg-baseline',
  },
};

export function IncidentStatusBadge({ status, className }: { status: IncidentStatus; className?: string }) {
  const { label, tone, dot } = toneOf(INCIDENT_STATUS_TONES, status);
  return (
    <BadgeShell tone={tone} dot={dot} className={className} title={`处置状态：${label}`}>
      {label}
    </BadgeShell>
  );
}

/* ------------------------------------------------------------------ */
/* 日志来源类型                                                         */
/* ------------------------------------------------------------------ */

export const SOURCE_TYPE_HINTS: Record<SourceType, string> = {
  auth: '认证日志（auth.log / secure）',
  syslog: '系统日志（syslog / messages）',
  auditd: '审计日志（audit.log）',
  logcat: 'Android 日志（logcat）',
};

const SOURCE_TYPE_BADGE =
  'inline-flex items-center whitespace-nowrap rounded-full border border-line bg-surface-raised/70 px-2 py-0.5 font-mono text-[11px] leading-none text-ink-muted';

export function SourceTypeBadge({
  sourceType,
  className,
}: {
  sourceType: SourceType | (string & {});
  className?: string;
}) {
  const hint = (SOURCE_TYPE_HINTS as Record<string, string>)[sourceType] ?? '日志来源';
  return (
    <span className={cx(SOURCE_TYPE_BADGE, className)} title={`日志来源：${hint}`}>
      {sourceType}
    </span>
  );
}

/* ------------------------------------------------------------------ */
/* 攻击阶段                                                             */
/* ------------------------------------------------------------------ */

interface StageTone {
  label: string;
  tone: string;
}

const STAGE_TONES: Record<string, StageTone> = {
  initial_access: {
    label: '初始访问',
    tone: 'border-security-high/35 bg-security-high/10 text-fg-high',
  },
  privilege_escalation: {
    label: '提权',
    tone: 'border-security-critical/35 bg-security-critical/10 text-fg-critical',
  },
  execution: {
    label: '恶意执行',
    tone: 'border-caution/35 bg-caution/10 text-fg-caution',
  },
  persistence: {
    label: '持久化',
    tone: 'border-line-strong bg-surface-raised text-ink-muted',
  },
  privacy_collection: {
    label: '隐私采集',
    tone: 'border-privacy-sensitive/35 bg-privacy-sensitive/10 text-fg-sensitive',
  },
  exfiltration: {
    label: '外传',
    tone: 'border-privacy-magenta/35 bg-privacy-magenta/10 text-fg-magenta',
  },
};

const STAGE_FALLBACK: StageTone = {
  label: '未分类',
  tone: 'border-line bg-surface-raised/60 text-ink-faint',
};

export const STAGE_LABELS: Record<string, string> = Object.fromEntries(
  Object.entries(STAGE_TONES).map(([stage, { label }]) => [stage, label]),
);

function humanizeStage(stage: string): string {
  return stage.replace(/[_-]+/g, ' ').trim() || STAGE_FALLBACK.label;
}

export function StageBadge({ stage, className }: { stage: AttackStage | null; className?: string }) {
  const resolved =
    stage == null
      ? STAGE_FALLBACK
      : (STAGE_TONES[stage] ?? { ...STAGE_FALLBACK, label: humanizeStage(stage) });
  return (
    <BadgeShell tone={resolved.tone} className={className} title={`攻击阶段：${resolved.label}`}>
      {resolved.label}
    </BadgeShell>
  );
}

/* ------------------------------------------------------------------ */
/* 图谱类别与 LLM 状态单一真值                                           */
/* ------------------------------------------------------------------ */

export const NODE_CATEGORY_LABELS: Record<GraphNodeCategory, string> = {
  ip: '攻击源 IP',
  user: '系统账号',
  process: '执行进程',
  file: '敏感文件',
  device: '隐私设备',
};

const LLM_SOURCE_META: Record<LlmConfigSource, Tone> = {
  runtime: {
    label: '自定义模型已就绪',
    tone: 'border-baseline/40 bg-baseline/10 text-fg-baseline',
    dot: 'bg-baseline',
  },
  env: {
    label: '环境模型已就绪',
    tone: 'border-info/40 bg-info/10 text-fg-info',
    dot: 'bg-info',
  },
  unconfigured: {
    label: '离线模板兜底',
    tone: 'border-caution/40 bg-caution/10 text-fg-caution',
    dot: 'bg-caution',
  },
};

export function LlmConfigSourceBadge({ source, className }: { source: LlmConfigSource; className?: string }) {
  const meta = LLM_SOURCE_META[source] ?? LLM_SOURCE_META.unconfigured;
  return (
    <BadgeShell tone={meta.tone} dot={meta.dot} className={className}>
      {meta.label}
    </BadgeShell>
  );
}

export function llmCapabilityLabel(llm: LlmCapability | null): { label: string; dot: string; text: string } {
  if (!llm) return { label: '待探测', dot: 'bg-ink-faint', text: 'text-ink-faint' };
  if (llm.status === 'connected') return { label: 'AI 联调已就绪', dot: 'bg-baseline', text: 'text-baseline' };
  if (llm.status === 'degraded') return { label: '降级 · 模板兜底', dot: 'bg-caution', text: 'text-caution' };
  return { label: '离线模板兜底', dot: 'bg-caution', text: 'text-caution' };
}

export function AnalysisSourceBadge({
  source,
  compact = false,
  className,
}: {
  source: AnalysisSource | null;
  compact?: boolean;
  className?: string;
}) {
  if (!source) {
    return (
      <BadgeShell
        tone="border-line bg-surface-raised text-ink-faint"
        dot="bg-ink-faint"
        className={className}
      >
        尚未研判
      </BadgeShell>
    );
  }
  if (source === 'openai_compatible') {
    return (
      <BadgeShell
        tone="border-info/40 bg-info/10 text-fg-info"
        dot="bg-info"
        className={className}
      >
        {compact ? 'AI 研判' : 'AI 研判 · OpenAI 兼容'}
      </BadgeShell>
    );
  }
  return (
    <BadgeShell
      tone="border-caution/40 bg-caution/10 text-fg-caution"
      dot="bg-caution"
      className={className}
    >
      {compact ? '模板研判' : '离线模板研判'}
    </BadgeShell>
  );
}
