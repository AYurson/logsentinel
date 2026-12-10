import type { GraphNodeCategory, RiskDomain, SourceType } from '../types/api';

/**
 * ECharts 与深色 SVG 可视化单一调色板来源（对应 tailwind.config.ts 令牌）
 */
export const CHART_COLORS = {
  security: '#F43F5E',
  securityHigh: '#F97316',
  privacy: '#479A9E',
  privacyMagenta: '#6A8CAF',
  neutral: '#10B981',
  info: '#38BDF8',
  caution: '#F59E0B',
  edgeNeutral: '#7C8799',
  canvas: '#090D16',
  surface: '#111827',
  surfaceSunken: '#0C121F',
  line: '#1F2937',
  lineStrong: '#2C384B',
  ink: '#F3F4F6',
  inkLabel: '#E5E7EB',
  inkMuted: '#9CA3AF',
  inkFaint: '#7C8799',
} as const;

/** 日志源占比配色（低对比度钢蓝/灰绿/岩灰色阶，与安全红与隐私青清晰区分） */
export const SOURCE_COLORS: Record<SourceType, string> = {
  auth: '#5A8AB5',
  syslog: '#7896B2',
  auditd: '#8E9BAC',
  logcat: '#6B9B8E',
};

export const SOURCE_FALLBACK_COLOR = '#475569';

export function sourceColorOf(sourceType: string): string {
  return (SOURCE_COLORS as Record<string, string>)[sourceType] ?? SOURCE_FALLBACK_COLOR;
}

export const RISK_DOMAIN_CHART_COLORS: Record<RiskDomain, string> = {
  security: CHART_COLORS.security,
  privacy: CHART_COLORS.privacy,
  neutral: CHART_COLORS.neutral,
};

/** Tooltip 内联 CSS 用的安全字体栈（不含双引号） */
export const CHART_MONO = 'JetBrains Mono, IBM Plex Mono, Menlo, Consolas, monospace';
export const CHART_SANS =
  'Inter, HarmonyOS Sans SC, PingFang SC, Microsoft YaHei, Noto Sans CJK SC, system-ui, sans-serif';

export interface GraphCategoryVisual {
  symbol: 'diamond' | 'circle' | 'roundRect' | 'rect' | 'pin';
  stroke: string;
  fill: string;
}

export function withAlpha(hex: string, alpha: number): string {
  const clean = hex.replace('#', '');
  const r = Number.parseInt(clean.slice(0, 2), 16);
  const g = Number.parseInt(clean.slice(2, 4), 16);
  const b = Number.parseInt(clean.slice(4, 6), 16);
  return `rgba(${r}, ${g}, ${b}, ${alpha})`;
}

export const GRAPH_CATEGORY_VISUALS: Record<GraphNodeCategory, GraphCategoryVisual> = {
  ip: {
    symbol: 'diamond',
    stroke: CHART_COLORS.security,
    fill: withAlpha(CHART_COLORS.security, 0.16),
  },
  user: {
    symbol: 'circle',
    stroke: CHART_COLORS.info,
    fill: withAlpha(CHART_COLORS.info, 0.16),
  },
  process: {
    symbol: 'roundRect',
    stroke: CHART_COLORS.securityHigh,
    fill: withAlpha(CHART_COLORS.securityHigh, 0.16),
  },
  file: {
    symbol: 'rect',
    stroke: CHART_COLORS.privacy,
    fill: withAlpha(CHART_COLORS.privacy, 0.16),
  },
  device: {
    symbol: 'pin',
    stroke: CHART_COLORS.privacyMagenta,
    fill: withAlpha(CHART_COLORS.privacyMagenta, 0.16),
  },
};

/** ECharts Tooltip 共享行渲染（左右对齐 + tabular-nums，调用方负责转义 HTML） */
export function chartTooltipRow(labelHtml: string, valueHtml: string, dotColor?: string): string {
  const dot = dotColor
    ? `<span style="width:8px;height:8px;border-radius:9999px;background:${dotColor};display:inline-block;flex-shrink:0"></span>`
    : '';
  return (
    `<div style="display:flex;align-items:center;gap:6px;margin-top:4px;font-size:12px;color:${CHART_COLORS.ink}">` +
    dot +
    `<span style="color:${CHART_COLORS.inkMuted}">${labelHtml}</span>` +
    `<span style="margin-left:auto;padding-left:16px;font-family:${CHART_MONO};font-variant-numeric:tabular-nums">${valueHtml}</span>` +
    `</div>`
  );
}
