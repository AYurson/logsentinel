import type { ReactNode } from 'react';
import type {
  AttackStage,
  IncidentStatus,
  RiskDomain,
  Severity,
  SourceType,
} from '../../types/api';

/* ------------------------------------------------------------------ */
/* 视觉约定                                                             */
/* ------------------------------------------------------------------ */

/*
 * 全站徽章统一「1px 细边框 + 微透明底色 + 语义色圆点」，严禁纯色实心块：
 * - 边框与圆点使用 tailwind.config.ts 中的语义令牌原色，保证风险语义一眼可辨；
 * - 文字使用同色系 300 档浅色：11px 字号下，玫红 #F43F5E / 紫 #A855F7 原色在
 *   #111827 表面只有 4.1–4.9:1，浅色档可稳定在 9:1 以上，避免低对比度排版；
 * - 圆点只出现在「状态类」徽章（级别 / 风险域 / 处置状态），
 *   技术分类类（来源类型 / 攻击阶段）不加圆点，避免色点噪声。
 */

type ClassValue = string | false | null | undefined;

function cx(...parts: ClassValue[]): string {
  return parts.filter((part): part is string => typeof part === 'string' && part.length > 0).join(' ');
}

const BADGE_BASE =
  'inline-flex items-center gap-1.5 whitespace-nowrap rounded border px-1.5 py-0.5 text-[11px] font-medium leading-none';

const DOT_BASE = 'h-1.5 w-1.5 flex-none rounded-full';

interface BadgeShellProps {
  /** 边框 / 底色 / 文字的颜色组合 */
  tone: string;
  /** 语义色圆点，不传则不渲染 */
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

/** 后端枚举若出现前端未收录的取值，退化为中性样式并原样展示该取值。 */
function toneOf(map: Record<string, Tone>, key: string | null | undefined): Tone {
  if (key == null) return FALLBACK_TONE;
  return map[key] ?? { ...FALLBACK_TONE, label: key };
}

/* ------------------------------------------------------------------ */
/* 严重级别                                                             */
/* ------------------------------------------------------------------ */

/** 严重级别中文标签：供筛选器、图例与表格复用。 */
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
    tone: 'border-security-critical/40 bg-security-critical/10 text-rose-300',
    dot: 'bg-security-critical',
  },
  high: {
    label: SEVERITY_LABELS.high,
    tone: 'border-security-high/40 bg-security-high/10 text-orange-300',
    dot: 'bg-security-high',
  },
  medium: {
    label: SEVERITY_LABELS.medium,
    tone: 'border-caution/40 bg-caution/10 text-amber-300',
    dot: 'bg-caution',
  },
  low: {
    label: SEVERITY_LABELS.low,
    tone: 'border-info/40 bg-info/10 text-sky-300',
    dot: 'bg-info',
  },
  info: {
    label: SEVERITY_LABELS.info,
    tone: 'border-ink-faint/40 bg-ink-faint/10 text-slate-400',
    dot: 'bg-ink-faint',
  },
};

export interface SeverityBadgeProps {
  severity: Severity;
  className?: string;
}

export function SeverityBadge({ severity, className }: SeverityBadgeProps) {
  const { label, tone, dot } = toneOf(SEVERITY_TONES, severity);
  return (
    <BadgeShell tone={tone} dot={dot} className={className} title={`严重级别：${label}`}>
      {label}
    </BadgeShell>
  );
}

/* ------------------------------------------------------------------ */
/* 风险域                                                               */
/* ------------------------------------------------------------------ */

/** 风险域中文标签：安全威胁（红橙）/ 隐私侵犯（紫）/ 正常基线（绿）三色互不混用。 */
export const RISK_DOMAIN_LABELS: Record<RiskDomain, string> = {
  security: '安全威胁',
  privacy: '隐私侵犯',
  neutral: '正常基线',
};

const RISK_DOMAIN_TONES: Record<RiskDomain, Tone> = {
  security: {
    label: RISK_DOMAIN_LABELS.security,
    tone: 'border-security-critical/40 bg-security-critical/10 text-rose-300',
    dot: 'bg-security-critical',
  },
  privacy: {
    label: RISK_DOMAIN_LABELS.privacy,
    tone: 'border-privacy-sensitive/40 bg-privacy-sensitive/10 text-purple-300',
    dot: 'bg-privacy-sensitive',
  },
  neutral: {
    label: RISK_DOMAIN_LABELS.neutral,
    tone: 'border-baseline/40 bg-baseline/10 text-emerald-300',
    dot: 'bg-baseline',
  },
};

export interface RiskDomainBadgeProps {
  riskDomain: RiskDomain;
  className?: string;
}

export function RiskDomainBadge({ riskDomain, className }: RiskDomainBadgeProps) {
  const { label, tone, dot } = toneOf(RISK_DOMAIN_TONES, riskDomain);
  return (
    <BadgeShell tone={tone} dot={dot} className={className} title={`风险域：${label}`}>
      {label}
    </BadgeShell>
  );
}

/* ------------------------------------------------------------------ */
/* 事件处置状态                                                         */
/* ------------------------------------------------------------------ */

/** 事件处置状态中文标签。 */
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
    tone: 'border-caution/40 bg-caution/10 text-amber-300',
    dot: 'bg-caution',
  },
  investigating: {
    label: INCIDENT_STATUS_LABELS.investigating,
    tone: 'border-info/40 bg-info/10 text-sky-300',
    dot: 'bg-info',
  },
  confirmed: {
    label: INCIDENT_STATUS_LABELS.confirmed,
    tone: 'border-security-critical/40 bg-security-critical/10 text-rose-300',
    dot: 'bg-security-critical',
  },
  false_positive: {
    label: INCIDENT_STATUS_LABELS.false_positive,
    tone: 'border-line-strong bg-surface-raised text-ink-muted',
    dot: 'bg-ink-faint',
  },
  resolved: {
    label: INCIDENT_STATUS_LABELS.resolved,
    tone: 'border-baseline/40 bg-baseline/10 text-emerald-300',
    dot: 'bg-baseline',
  },
};

export interface IncidentStatusBadgeProps {
  status: IncidentStatus;
  className?: string;
}

export function IncidentStatusBadge({ status, className }: IncidentStatusBadgeProps) {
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

/** 日志来源说明：徽章本体保持等宽英文原名，说明放在 title 中。 */
export const SOURCE_TYPE_HINTS: Record<SourceType, string> = {
  auth: '认证日志（auth.log / secure）',
  syslog: '系统日志（syslog / messages）',
  auditd: '审计日志（audit.log）',
  logcat: 'Android 日志（logcat）',
};

const SOURCE_TYPE_BADGE =
  'inline-flex items-center whitespace-nowrap rounded-full border border-line bg-surface-raised/70 px-2 py-0.5 font-mono text-[11px] leading-none text-ink-muted';

export interface SourceTypeBadgeProps {
  /** 允许后端在契约外返回新来源类型，原样展示 */
  sourceType: SourceType | (string & {});
  className?: string;
}

export function SourceTypeBadge({ sourceType, className }: SourceTypeBadgeProps) {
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

/*
 * 阶段色只区分「安全链路 / 隐私链路」两个家族，并按攻击推进略微升温，
 * 与严重级别的红橙琥珀保持同族但语义不同（标签文字不同，不会混淆）。
 */
const STAGE_TONES: Record<string, StageTone> = {
  initial_access: {
    label: '初始访问',
    tone: 'border-security-high/35 bg-security-high/10 text-orange-300',
  },
  privilege_escalation: {
    label: '提权',
    tone: 'border-security-critical/35 bg-security-critical/10 text-rose-300',
  },
  execution: {
    label: '恶意执行',
    tone: 'border-caution/35 bg-caution/10 text-amber-300',
  },
  persistence: {
    label: '持久化',
    tone: 'border-line-strong bg-surface-raised text-ink-muted',
  },
  privacy_collection: {
    label: '隐私采集',
    tone: 'border-privacy-sensitive/35 bg-privacy-sensitive/10 text-purple-300',
  },
  exfiltration: {
    label: '外传',
    tone: 'border-privacy-magenta/35 bg-privacy-magenta/10 text-pink-300',
  },
};

const STAGE_FALLBACK: StageTone = {
  label: '未分类',
  tone: 'border-line bg-surface-raised/60 text-ink-faint',
};

/** 攻击阶段中文标签：`AttackStage` 为开放联合，新规则阶段无需改动前端。 */
export const STAGE_LABELS: Record<string, string> = Object.fromEntries(
  Object.entries(STAGE_TONES).map(([stage, { label }]) => [stage, label]),
);

function humanizeStage(stage: string): string {
  return stage.replace(/[_-]+/g, ' ').trim() || STAGE_FALLBACK.label;
}

export interface StageBadgeProps {
  stage: AttackStage | null;
  className?: string;
}

export function StageBadge({ stage, className }: StageBadgeProps) {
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
