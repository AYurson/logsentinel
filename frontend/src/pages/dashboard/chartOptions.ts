import type { EChartsOption } from 'echarts';
import {
  escapeHtml,
  formatCount,
  formatUtcCompact,
  parseUtc,
  truncateMiddle,
} from '../../lib/format';
import {
  chartFonts,
  lightChartMotion,
  chartTooltipStyle,
  chartTooltipRow,
  getChartColors,
  getRiskDomainChartColors,
  sourceColorOf,
  withAlpha,
} from '../../theme/chart';
import type { ThemeMode } from '../../context/ThemeContext';
import type {
  RiskDomain,
  SourceShare,
  TimelinePoint,
  TopSensitiveResource,
} from '../../types/api';
import { RISK_DOMAIN_LABELS } from '../../components/soc/Badges';

const MAX_TIMELINE_BUCKETS = 96;
const RESOURCE_LABEL_CHARS = 24;

export interface TimelineRow {
  timestamp: string;
  epoch: number;
  security: number;
  privacy: number;
}

interface TooltipParam {
  dataIndex?: number;
}

function pad2(value: number): string {
  return String(value).padStart(2, '0');
}

function formatAxisTick(epochMs: number, spanMs: number): string {
  const date = new Date(epochMs);
  const hhmm = `${pad2(date.getUTCHours())}:${pad2(date.getUTCMinutes())}`;
  if (spanMs < 3_600_000) return `${hhmm}:${pad2(date.getUTCSeconds())}`;
  if (spanMs <= 12 * 3_600_000) return hhmm;
  return `${pad2(date.getUTCMonth() + 1)}-${pad2(date.getUTCDate())} ${hhmm}`;
}

/**
 * 归一化时间桶序列：
 * - 常规区间按中位步长补 0 桶；
 * - 跨日/长静默间隔不再退化成「两峰之间一条大斜线」，而是在每个活跃窗口前后补零值锚点，
 *   让静默时段保持贴地 0 基线。
 */
export function toTimelineRows(points: TimelinePoint[]): TimelineRow[] {
  const rows = points
    .map((point) => {
      const parsed = parseUtc(point.timestamp);
      return {
        ...point,
        epoch: parsed ? parsed.getTime() : Number.NaN,
      };
    })
    .filter((row) => Number.isFinite(row.epoch))
    .sort((a, b) => a.epoch - b.epoch);

  if (rows.length === 0) return [];
  if (rows.length === 1) {
    const only = rows[0];
    const padMs = 60_000;
    return [
      { timestamp: new Date(only.epoch - padMs).toISOString(), epoch: only.epoch - padMs, security: 0, privacy: 0 },
      only,
      { timestamp: new Date(only.epoch + padMs).toISOString(), epoch: only.epoch + padMs, security: 0, privacy: 0 },
    ];
  }

  const deltas: number[] = [];
  for (let i = 1; i < rows.length; i += 1) {
    const delta = rows[i].epoch - rows[i - 1].epoch;
    if (delta > 0) deltas.push(delta);
  }
  if (deltas.length === 0) return rows;

  deltas.sort((a, b) => a - b);
  const step = deltas[0] ?? 60_000;
  const maxDelta = deltas[deltas.length - 1] ?? step;
  const first = rows[0].epoch;
  const last = rows[rows.length - 1].epoch;

  // 仅当最小步长不超过 1 小时、总跨度 <= 96 桶且无超大断层时做均匀补零；否则按突发簇补 0 锚点
  if (
    step <= 3_600_000 &&
    (last - first) / step <= MAX_TIMELINE_BUCKETS &&
    maxDelta <= Math.max(step * 4, 1_800_000)
  ) {
    const byEpoch = new Map(rows.map((row) => [row.epoch, row]));
    const filled: TimelineRow[] = [];
    for (let epoch = first; epoch <= last; epoch += step) {
      filled.push(
        byEpoch.get(epoch) ?? {
          timestamp: new Date(epoch).toISOString(),
          epoch,
          security: 0,
          privacy: 0,
        },
      );
    }
    return filled;
  }

  // 跨长静默区间：在每段突发前后插入贴近边缘的 0 锚点，彻底消除斜拉三角伪影
  const anchorStep = Math.max(60_000, Math.min(300_000, Math.round((last - first) / 120)));
  const anchored: TimelineRow[] = [
    {
      timestamp: new Date(first - anchorStep).toISOString(),
      epoch: first - anchorStep,
      security: 0,
      privacy: 0,
    },
  ];
  for (let i = 0; i < rows.length; i += 1) {
    const curr = rows[i];
    const prev = i > 0 ? rows[i - 1] : null;
    if (prev && curr.epoch - prev.epoch > anchorStep * 3) {
      anchored.push({
        timestamp: new Date(prev.epoch + anchorStep).toISOString(),
        epoch: prev.epoch + anchorStep,
        security: 0,
        privacy: 0,
      });
      anchored.push({
        timestamp: new Date(curr.epoch - anchorStep).toISOString(),
        epoch: curr.epoch - anchorStep,
        security: 0,
        privacy: 0,
      });
    }
    anchored.push(curr);
  }
  anchored.push({
    timestamp: new Date(last + anchorStep).toISOString(),
    epoch: last + anchorStep,
    security: 0,
    privacy: 0,
  });
  return anchored;
}

export function buildTimelineOption(
  rows: TimelineRow[],
  theme: ThemeMode = 'dark',
): EChartsOption | null {
  if (rows.length === 0) return null;
  const colors = getChartColors(theme);
  const axisLineColor = theme === 'light' ? colors.lineStrong : colors.line;
  const span = rows[rows.length - 1].epoch - rows[0].epoch;
  const showSymbol = rows.length <= 24;
  // 深色保留原有纵向渐变面积；浅色使用低透明度纯色填充。
  const area = (color: string) =>
    theme === 'light'
      ? { color: withAlpha(color, 0.1) }
      : {
          color: {
            type: 'linear' as const,
            x: 0,
            y: 0,
            x2: 0,
            y2: 1,
            colorStops: [
              { offset: 0, color: withAlpha(color, 0.22) },
              { offset: 1, color: withAlpha(color, 0) },
            ],
          },
        };

  return {
    ...(theme === 'light'
      ? lightChartMotion()
      : { animation: false, animationDuration: 250, animationDurationUpdate: 250 }),
    grid: { top: 14, right: 16, bottom: 26, left: 36 },
    tooltip: {
      trigger: 'axis',
      confine: true,
      ...chartTooltipStyle(theme),
      borderWidth: 1,
      padding: [8, 10],
      textStyle: { color: colors.ink, fontSize: 12, fontFamily: chartFonts(theme).mono },
      axisPointer: { type: 'line', lineStyle: { color: colors.lineStrong, width: 1 } },
      formatter: (params: unknown) => {
        const list = (Array.isArray(params) ? params : [params]) as TooltipParam[];
        const row = rows[list[0]?.dataIndex ?? -1];
        if (!row) return '';
        return (
          `<div style="min-width:168px">` +
          `<div style="font-size:11px;color:${colors.inkMuted}">${formatUtcCompact(row.timestamp)} UTC</div>` +
          chartTooltipRow('安全威胁', formatCount(row.security), colors.security, theme) +
          chartTooltipRow('隐私侵犯', formatCount(row.privacy), colors.privacy, theme) +
          `</div>`
        );
      },
    },
    xAxis: {
      type: 'time',
      axisLine: { lineStyle: { color: axisLineColor } },
      axisTick: { show: false },
      splitLine: { show: false },
      axisLabel: {
        color: colors.inkFaint,
        fontFamily: chartFonts(theme).mono,
        fontSize: 11,
        hideOverlap: true,
        formatter: (value: number) => formatAxisTick(value, span),
      },
    },
    yAxis: {
      type: 'value',
      min: 0,
      minInterval: 1,
      axisLine: { show: false },
      axisTick: { show: false },
      axisLabel: { color: colors.inkFaint, fontFamily: chartFonts(theme).mono, fontSize: 11 },
      splitLine: { lineStyle: { color: colors.line, type: 'dashed' } },
    },
    series: [
      {
        name: '安全威胁',
        type: 'line',
        smooth: 0.08,
        showSymbol,
        symbol: 'circle',
        ...(theme === 'dark' && { emphasis: { scale: false } }),
        symbolSize: 5,
        lineStyle: { color: colors.security, width: 1.75 },
        itemStyle: { color: colors.security, borderColor: colors.surface, borderWidth: 1 },
        areaStyle: area(colors.security),
        data: rows.map((row) => [row.epoch, row.security]),
      },
      {
        name: '隐私侵犯',
        type: 'line',
        smooth: 0.08,
        showSymbol,
        symbol: 'circle',
        ...(theme === 'dark' && { emphasis: { scale: false } }),
        symbolSize: 5,
        lineStyle: { color: colors.privacy, width: 1.75 },
        itemStyle: { color: colors.privacy, borderColor: colors.surface, borderWidth: 1 },
        areaStyle: area(colors.privacy),
        data: rows.map((row) => [row.epoch, row.privacy]),
      },
    ],
  };
}

export function buildResourceOption(
  items: TopSensitiveResource[],
  theme: ThemeMode = 'dark',
): EChartsOption | null {
  if (items.length === 0) return null;
  const colors = getChartColors(theme);
  const domainColors = getRiskDomainChartColors(theme);
  const axisLineColor = theme === 'light' ? colors.lineStrong : colors.line;

  return {
    ...(theme === 'light'
      ? lightChartMotion()
      : { animation: false, animationDuration: 250, animationDurationUpdate: 250 }),
    grid: { top: 6, right: 36, bottom: 22, left: 6, containLabel: true },
    tooltip: {
      trigger: 'axis',
      confine: true,
      ...chartTooltipStyle(theme),
      borderWidth: 1,
      padding: [8, 10],
      textStyle: { color: colors.ink, fontSize: 12, fontFamily: chartFonts(theme).mono },
      axisPointer: { type: 'shadow', shadowStyle: { color: withAlpha(colors.inkMuted, 0.08) } },
      formatter: (params: unknown) => {
        const list = (Array.isArray(params) ? params : [params]) as TooltipParam[];
        const item = items[list[0]?.dataIndex ?? -1];
        if (!item) return '';
        const domain = item.risk_domain as RiskDomain;
        return (
          `<div style="max-width:320px">` +
          `<div style="font-size:12px;color:${colors.ink};overflow-wrap:anywhere;word-break:normal">${escapeHtml(
            item.resource_target,
          )}</div>` +
          `<div style="margin-top:4px;font-size:11px;color:${colors.inkMuted}">资源类型 ${escapeHtml(
            item.resource_type,
          )}</div>` +
          chartTooltipRow(
            escapeHtml(RISK_DOMAIN_LABELS[domain] ?? domain),
            escapeHtml(`${formatCount(item.count)} 次`),
            domainColors[domain] ?? colors.inkFaint,
            theme,
          ) +
          `</div>`
        );
      },
    },
    xAxis: {
      type: 'value',
      minInterval: 1,
      axisLine: { show: false },
      axisTick: { show: false },
      axisLabel: { color: colors.inkFaint, fontFamily: chartFonts(theme).mono, fontSize: 11 },
      splitLine: { lineStyle: { color: colors.line, type: 'dashed' } },
    },
    yAxis: {
      type: 'category',
      inverse: true,
      // 仅在数据侧做单次中间截断（保头尾文件名），不再叠加 ECharts 尾部截断以免文件名被破坏
      data: items.map((item) => truncateMiddle(item.resource_target, RESOURCE_LABEL_CHARS)),
      axisLine: { lineStyle: { color: axisLineColor } },
      axisTick: { show: false },
      axisLabel: {
        color: colors.inkMuted,
        fontFamily: chartFonts(theme).mono,
        fontSize: 11,
      },
    },
    series: [
      {
        name: '受访次数',
        type: 'bar',
        barMaxWidth: 12,
        data: items.map((item) => ({
          value: item.count,
          itemStyle: {
            color: domainColors[item.risk_domain] ?? colors.inkFaint,
            borderRadius: [0, 2, 2, 0],
          },
        })),
        label: {
          show: true,
          position: 'right',
          distance: 6,
          color: colors.inkMuted,
          fontFamily: chartFonts(theme).mono,
          fontSize: 11,
          formatter: '{c}',
        },
      },
    ],
  };
}

export function buildSourceOption(
  items: SourceShare[],
  total: number,
  theme: ThemeMode = 'dark',
): EChartsOption | null {
  if (items.length === 0) return null;
  const colors = getChartColors(theme);

  const motion = theme === 'light' ? lightChartMotion() : { animation: false, animationDuration: 250 };
  return {
    ...motion,
    tooltip: {
      trigger: 'item',
      confine: true,
      ...chartTooltipStyle(theme),
      borderWidth: 1,
      padding: [8, 10],
      textStyle: { color: colors.ink, fontSize: 12, fontFamily: chartFonts(theme).mono },
      formatter: (params: unknown) => {
        const param = params as TooltipParam;
        const item = items[param.dataIndex ?? -1];
        if (!item) return '';
        return (
          `<div style="min-width:140px">` +
          `<div style="font-size:11px;color:${colors.inkMuted}">${escapeHtml(item.source_type)}</div>` +
          chartTooltipRow('事件数', formatCount(item.count), sourceColorOf(item.source_type, theme), theme) +
          chartTooltipRow('占比', `${(item.ratio * 100).toFixed(1)}%`, 'transparent', theme) +
          `</div>`
        );
      },
    },
    title: {
      text: formatCount(total),
      subtext: '日志事件',
      left: 'center',
      top: 'center',
      itemGap: 2,
      textStyle: { color: colors.ink, fontFamily: chartFonts(theme).mono, fontSize: 20, fontWeight: 600 },
      subtextStyle: { color: colors.inkFaint, fontSize: 11 },
    },
    series: [
      {
        name: '日志源',
        type: 'pie',
        radius: ['64%', '88%'],
        center: ['50%', '50%'],
        label: { show: false },
        labelLine: { show: false },
        itemStyle: { borderColor: colors.surface, borderWidth: theme === 'light' ? 2 : 1 },
        emphasis: motion.animation ? { scaleSize: 4 } : { scale: false },
        data: items.map((item) => ({
          name: item.source_type,
          value: item.count,
          itemStyle: { color: sourceColorOf(item.source_type, theme) },
        })),
      },
    ],
  };
}
