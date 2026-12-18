import type { ThemeMode } from '../context/ThemeContext';
import type { GraphNodeCategory, RiskDomain, SourceType } from '../types/api';

/**
 * ECharts 与 SVG 可视化单一调色板来源（对应 tailwind.config.ts 令牌）
 *
 * - `CHART_COLORS` / `SOURCE_COLORS` / `RISK_DOMAIN_CHART_COLORS` / `GRAPH_CATEGORY_VISUALS`
 *   始终指向深色基准，保持既有调用与导出向后兼容；
 * - 运行时请通过 `getChartColors(theme)` 等 getter 获取当前主题配色；
 * - 浅色主题采用 Fluent 配色，严禁紫色与洋红。
 */
export interface ChartColors {
  security: string;
  securityHigh: string;
  privacy: string;
  privacyMagenta: string;
  neutral: string;
  info: string;
  caution: string;
  edgeNeutral: string;
  canvas: string;
  surface: string;
  surfaceSunken: string;
  line: string;
  lineStrong: string;
  ink: string;
  inkLabel: string;
  inkMuted: string;
  inkFaint: string;
}

export const CHART_COLORS: ChartColors = {
  security: '#ff453a',
  securityHigh: '#ff9f0a',
  privacy: '#5ac8fa',
  privacyMagenta: '#40b3a2',
  neutral: '#30d158',
  info: '#0a84ff',
  caution: '#ffd60a',
  edgeNeutral: '#909093',
  canvas: '#1c1c1e',
  surface: '#2c2c2e',
  surfaceSunken: '#232325',
  line: 'rgba(255,255,255,0.08)',
  lineStrong: 'rgba(255,255,255,0.12)',
  ink: '#eeeeef',
  inkLabel: '#e5e5e7',
  inkMuted: '#afafb1',
  inkFaint: '#89898c',
};

/** 浅色图表色保持六位十六进制，供 withAlpha 使用。 */
export const LIGHT_CHART_COLORS: ChartColors = {
  security: '#e81123',
  securityHigh: '#d97706',
  privacy: '#0078d4',
  privacyMagenta: '#038387',
  neutral: '#107c41',
  info: '#0078d4',
  caution: '#ffb900',
  edgeNeutral: '#797775',
  canvas: '#f3f2f1',
  surface: '#FFFFFF',
  surfaceSunken: '#edebe9',
  line: '#e1dfdd',
  lineStrong: '#d1d1d1',
  ink: '#201f1e',
  inkLabel: '#201f1e',
  inkMuted: '#605e5c',
  inkFaint: '#797775',
};

export function getChartColors(theme: ThemeMode = 'dark'): ChartColors {
  return theme === 'light' ? LIGHT_CHART_COLORS : CHART_COLORS;
}

/** 日志源占比配色（低对比度钢蓝/灰绿/岩灰色阶，与安全红与隐私青清晰区分） */
export const SOURCE_COLORS: Record<SourceType, string> = {
  auth: '#579deb',
  syslog: '#80c8dc',
  auditd: '#a6a6ab',
  logcat: '#68b9a5',
};

/** 浅色日志源配色：Fluent 蓝 / 青 / 石板灰 / 松绿。 */
export const LIGHT_SOURCE_COLORS: Record<SourceType, string> = {
  auth: '#0078d4',
  syslog: '#038387',
  auditd: '#697889',
  logcat: '#107c41',
};

export const SOURCE_FALLBACK_COLOR = '#77777c';
export const LIGHT_SOURCE_FALLBACK_COLOR = '#697889';

export function getSourceColors(theme: ThemeMode = 'dark'): Record<SourceType, string> {
  return theme === 'light' ? LIGHT_SOURCE_COLORS : SOURCE_COLORS;
}

export function sourceColorOf(sourceType: string, theme: ThemeMode = 'dark'): string {
  const colors = getSourceColors(theme) as Record<string, string>;
  return colors[sourceType] ?? (theme === 'light' ? LIGHT_SOURCE_FALLBACK_COLOR : SOURCE_FALLBACK_COLOR);
}

export const RISK_DOMAIN_CHART_COLORS: Record<RiskDomain, string> = {
  security: CHART_COLORS.security,
  privacy: CHART_COLORS.privacy,
  neutral: CHART_COLORS.neutral,
};

export function getRiskDomainChartColors(theme: ThemeMode = 'dark'): Record<RiskDomain, string> {
  const colors = getChartColors(theme);
  return {
    security: colors.security,
    privacy: colors.privacy,
    neutral: colors.neutral,
  };
}

/** Tooltip 内联 CSS 用的安全字体栈（不含双引号） */
export const CHART_MONO = 'JetBrains Mono, IBM Plex Mono, Menlo, Consolas, monospace';
export const CHART_SANS =
  'Inter, HarmonyOS Sans SC, PingFang SC, Microsoft YaHei, Noto Sans CJK SC, system-ui, sans-serif';

const LIGHT_FONT = 'Segoe UI Variable, -apple-system, Segoe UI, PingFang SC, Microsoft YaHei, system-ui, sans-serif';

export function lightChartMotion() {
  return {
    animation: !globalThis.matchMedia?.('(prefers-reduced-motion: reduce)').matches,
    animationDuration: 200,
    animationDurationUpdate: 150,
    animationEasing: 'cubicOut' as const,
    animationEasingUpdate: 'cubicOut' as const,
  };
}

export function chartFonts(theme: ThemeMode) {
  return theme === 'light'
    ? { mono: LIGHT_FONT, sans: LIGHT_FONT }
    : {
        mono: 'SF Mono, ui-monospace, SFMono-Regular, Menlo, Consolas, monospace',
        sans: 'SF Pro Text, -apple-system, BlinkMacSystemFont, PingFang SC, Segoe UI, system-ui, sans-serif',
      };
}

export function chartTooltipStyle(theme: ThemeMode) {
  const colors = getChartColors(theme);
  return {
    borderColor: colors.lineStrong,
    ...(theme === 'light'
      ? {
          backgroundColor: 'rgba(255,255,255,0.88)',
          transitionDuration: 0,
          extraCssText:
            'backdrop-filter:blur(20px) saturate(140%);-webkit-backdrop-filter:blur(20px) saturate(140%);' +
            'border-radius:8px;box-shadow:0 8px 24px rgba(0,0,0,0.12);font-variant-numeric:tabular-nums;',
        }
      : {
          backgroundColor: 'rgba(44,44,46,0.80)',
          transitionDuration: 0,
          extraCssText:
            'backdrop-filter:blur(24px) saturate(180%);-webkit-backdrop-filter:blur(24px) saturate(180%);' +
            'border-radius:10px;box-shadow:0 12px 32px rgba(0,0,0,0.55);',
        }),
  };
}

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

function buildGraphCategoryVisuals(
  colors: ChartColors,
  fillAlpha: number,
): Record<GraphNodeCategory, GraphCategoryVisual> {
  return {
    ip: {
      symbol: 'diamond',
      stroke: colors.security,
      fill: withAlpha(colors.security, fillAlpha),
    },
    user: {
      symbol: 'circle',
      stroke: colors.info,
      fill: withAlpha(colors.info, fillAlpha),
    },
    process: {
      symbol: 'roundRect',
      stroke: colors.securityHigh,
      fill: withAlpha(colors.securityHigh, fillAlpha),
    },
    file: {
      symbol: 'rect',
      stroke: colors.privacy,
      fill: withAlpha(colors.privacy, fillAlpha),
    },
    device: {
      symbol: 'pin',
      stroke: colors.privacyMagenta,
      fill: withAlpha(colors.privacyMagenta, fillAlpha),
    },
  };
}

export const GRAPH_CATEGORY_VISUALS = buildGraphCategoryVisuals(CHART_COLORS, 0.16);
const LIGHT_GRAPH_CATEGORY_VISUALS = buildGraphCategoryVisuals(LIGHT_CHART_COLORS, 0.14);

export function getGraphCategoryVisuals(
  theme: ThemeMode = 'dark',
): Record<GraphNodeCategory, GraphCategoryVisual> {
  return theme === 'light' ? LIGHT_GRAPH_CATEGORY_VISUALS : GRAPH_CATEGORY_VISUALS;
}

/** ECharts Tooltip 共享行渲染（左右对齐 + tabular-nums，调用方负责转义 HTML） */
export function chartTooltipRow(
  labelHtml: string,
  valueHtml: string,
  dotColor?: string,
  theme: ThemeMode = 'dark',
): string {
  const colors = getChartColors(theme);
  const dot = dotColor
    ? `<span style="width:8px;height:8px;border-radius:9999px;background:${dotColor};display:inline-block;flex-shrink:0"></span>`
    : '';
  return (
    `<div style="display:flex;align-items:center;gap:6px;margin-top:4px;font-size:12px;color:${colors.ink}">` +
    dot +
    `<span style="color:${colors.inkMuted}">${labelHtml}</span>` +
    `<span style="margin-left:auto;padding-left:16px;font-family:${chartFonts(theme).mono};font-variant-numeric:tabular-nums">${valueHtml}</span>` +
    `</div>`
  );
}
