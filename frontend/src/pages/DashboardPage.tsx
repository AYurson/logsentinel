/**
 * 态势总览大屏（路由 `/`）—— docs/plan-phase4.md Wave 2 Task C
 *
 * 数据来源只有三处，不做任何本地兜底：
 * - `GET /api/v1/dashboard/overview`：评分、计数、双域趋势、敏感资源、来源占比、Top IP；
 * - `GET /api/v1/alerts`：当前口径最近落库的告警；
 * - `SocContext.liveAlerts`：SSE 实时推送的告警（与落库告警按 `alert_id` 去重合并）。
 *
 * 三条硬性约束：
 * 1. 统计口径跟随全局「当前批次」（`selectedBatchId === null` 即全局汇总）；
 * 2. 回放期间靠「防抖 + 最小刷新间隔」平滑刷新，图表不闪烁、旧数据不清空；
 * 3. 无事件时不画一堆 0，只给可执行的一键回放与接入引导。
 */

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import type { EChartsOption } from 'echarts';
import { ArrowRight, Download, Play, RefreshCw } from 'lucide-react';
import { getDashboardOverview, getReportExportUrl, listAlerts } from '../api/client';
import { RISK_DOMAIN_LABELS, RiskDomainBadge, SeverityBadge } from '../components/soc/Badges';
import { EChartBox } from '../components/soc/EChartBox';
import { useSoc } from '../context/SocContext';
import type {
  Alert,
  DashboardOverview,
  ReplaySpeed,
  RiskDomain,
  SourceShare,
  SourceType,
  TimelinePoint,
  TopSensitiveResource,
} from '../types/api';

/* ------------------------------------------------------------------ */
/* 常量                                                                 */
/* ------------------------------------------------------------------ */

/** 「一键演示回放」固定使用的答辩剧本与倍速。 */
const DEMO_SCENARIO_ID = 'scenario_intrusion_privacy';
const DEMO_SPEED: ReplaySpeed = 5;

/** dataVersion 抖动时的防抖窗口、两次取数之间的最小间隔与防抖最长等待（毫秒）。 */
const REFRESH_DEBOUNCE_MS = 700;
const MIN_REFRESH_GAP_MS = 1_000;
const MAX_REFRESH_WAIT_MS = 2_500;

/** 落库告警分页大小与合并后实时流的展示上限。 */
const ALERT_PAGE_SIZE = 12;
const STREAM_LIMIT = 40;

/** 趋势图补零的时间桶上限：超过即放弃补零，避免把稀疏长跨度硬撑成密集折线。 */
const MAX_TIMELINE_BUCKETS = 96;

/** 趋势 / 告警流面板与下排三面板的固定高度：等高对齐，避免出现半空的大卡片。 */
const PRIMARY_ROW_HEIGHT = 'h-[360px]';
const SECONDARY_ROW_HEIGHT = 'h-[336px]';

/** 敏感资源轴标签的最大字符数（超出取中间截断，保留根目录与文件名）。 */
const RESOURCE_LABEL_CHARS = 26;

const COLOR = {
  security: '#F43F5E',
  privacy: '#A855F7',
  neutral: '#10B981',
  surface: '#111827',
  line: '#1F2937',
  lineStrong: '#2C384B',
  ink: '#F3F4F6',
  inkMuted: '#9CA3AF',
  inkFaint: '#7C8799',
} as const;

/**
 * 日志源配色：刻意避开红 / 橙 / 紫 / 粉 / 琥珀 / 翠绿等风险语义色，
 * 只用青蓝与石板灰两族表达「占比」，不与风险域抢语义。
 */
const SOURCE_COLORS: Record<SourceType, string> = {
  auth: '#38BDF8',
  syslog: '#0EA5E9',
  auditd: '#94A3B8',
  logcat: '#2DD4BF',
};
const SOURCE_FALLBACK_COLOR = '#64748B';

const DOMAIN_COLORS: Record<RiskDomain, string> = {
  security: COLOR.security,
  privacy: COLOR.privacy,
  neutral: COLOR.neutral,
};

const DOMAIN_DOT_CLASS: Record<RiskDomain, string> = {
  security: 'bg-security-critical',
  privacy: 'bg-privacy-sensitive',
  neutral: 'bg-baseline',
};

/**
 * 图表等宽字体族：刻意不加内层引号——tooltip 的 HTML 片段写在 `style="…"` 属性里，
 * 带引号的字体名会把属性截断。
 */
const CHART_MONO = 'JetBrains Mono, IBM Plex Mono, Menlo, Consolas, monospace';

/* ------------------------------------------------------------------ */
/* 工具函数                                                             */
/* ------------------------------------------------------------------ */

type ClassValue = string | false | null | undefined;

function cx(...parts: ClassValue[]): string {
  return parts.filter((part): part is string => typeof part === 'string' && part.length > 0).join(' ');
}

function pad(value: number): string {
  return String(value).padStart(2, '0');
}

function formatCount(value: number): string {
  return Number.isFinite(value) ? Math.round(value).toLocaleString('en-US') : '0';
}

function toDate(iso: string): Date | null {
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? null : date;
}

/** `02:17:11`（UTC） */
function formatUtcClock(iso: string): string {
  const date = toDate(iso);
  if (!date) return iso;
  return `${pad(date.getUTCHours())}:${pad(date.getUTCMinutes())}:${pad(date.getUTCSeconds())}`;
}

/** `12-01 02:17:11`（UTC）：跨天告警也不会被误读成今天。 */
function formatUtcStamp(iso: string): string {
  const date = toDate(iso);
  if (!date) return iso;
  return `${pad(date.getUTCMonth() + 1)}-${pad(date.getUTCDate())} ${formatUtcClock(iso)}`;
}

/** 时间轴刻度：短于 1 小时精确到秒避免重复分钟刻度，超过 36 小时补日期。 */
function formatAxisTick(epochMs: number, spanMs: number): string {
  const date = new Date(epochMs);
  const hhmm = `${pad(date.getUTCHours())}:${pad(date.getUTCMinutes())}`;
  if (spanMs < 3_600_000) {
    return `${hhmm}:${pad(date.getUTCSeconds())}`;
  }
  if (spanMs <= 36 * 3_600_000) return hhmm;
  return `${pad(date.getUTCMonth() + 1)}-${pad(date.getUTCDate())} ${hhmm}`;
}

function sourceColor(sourceType: string): string {
  return (SOURCE_COLORS as Record<string, string>)[sourceType] ?? SOURCE_FALLBACK_COLOR;
}

function withAlpha(hex: string, alpha: number): string {
  const value = hex.replace('#', '');
  const r = Number.parseInt(value.slice(0, 2), 16);
  const g = Number.parseInt(value.slice(2, 4), 16);
  const b = Number.parseInt(value.slice(4, 6), 16);
  return `rgba(${r}, ${g}, ${b}, ${alpha})`;
}

/** 路径 / 设备名中间截断：`/home/alice/…personal_diary_2026.txt`，两端信息都保留。 */
function truncateMiddle(text: string, max: number): string {
  if (text.length <= max) return text;
  const head = Math.ceil((max - 1) * 0.42);
  const tail = max - 1 - head;
  return `${text.slice(0, head)}…${text.slice(text.length - tail)}`;
}

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

/** ECharts tooltip 回调入参（本页面只用到 dataIndex）。 */
interface TooltipParam {
  dataIndex?: number;
}

/* ------------------------------------------------------------------ */
/* 图表 option                                                          */
/* ------------------------------------------------------------------ */

interface TimelineRow {
  timestamp: string;
  epoch: number;
  security: number;
  privacy: number;
}

/**
 * 后端只返回「非空时间桶」，稀疏告警直接连线会被拉成一根斜线。
 * 这里按最小桶宽把中间缺失的桶补 0，让面积图如实呈现「这段时间没有命中」。
 */
function toTimelineRows(points: TimelinePoint[]): TimelineRow[] {
  const rows = points
    .map((point) => ({ ...point, epoch: Date.parse(point.timestamp) }))
    .filter((row) => Number.isFinite(row.epoch))
    .sort((a, b) => a.epoch - b.epoch);
  if (rows.length < 2) return rows;

  let step = Number.POSITIVE_INFINITY;
  for (let index = 1; index < rows.length; index += 1) {
    const delta = rows[index].epoch - rows[index - 1].epoch;
    if (delta > 0 && delta < step) step = delta;
  }
  if (!Number.isFinite(step) || step <= 0) return rows;

  const last = rows[rows.length - 1].epoch;
  if ((last - rows[0].epoch) / step > MAX_TIMELINE_BUCKETS) return rows;

  const byEpoch = new Map(rows.map((row) => [row.epoch, row]));
  const filled: TimelineRow[] = [];
  for (let epoch = rows[0].epoch; epoch <= last; epoch += step) {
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

function tooltipRow(label: string, value: string, color?: string): string {
  const dot = color
    ? `<span style="width:8px;height:8px;border-radius:9999px;background:${color};display:inline-block"></span>`
    : `<span style="width:8px;display:inline-block"></span>`;
  return (
    `<div style="display:flex;align-items:center;gap:6px;margin-top:3px;font-size:12px;color:${COLOR.ink}">` +
    dot +
    `<span>${label}</span>` +
    `<span style="margin-left:auto;padding-left:16px;font-family:${CHART_MONO};font-variant-numeric:tabular-nums">${value}</span>` +
    `</div>`
  );
}

function buildTimelineOption(rows: TimelineRow[]): EChartsOption | null {
  if (rows.length === 0) return null;
  const span = rows[rows.length - 1].epoch - rows[0].epoch;
  const showSymbol = rows.length <= 24;
  const area = (color: string) => ({
    color: {
      type: 'linear' as const,
      x: 0,
      y: 0,
      x2: 0,
      y2: 1,
      colorStops: [
        { offset: 0, color: withAlpha(color, 0.2) },
        { offset: 1, color: withAlpha(color, 0) },
      ],
    },
  });

  return {
    animationDuration: 250,
    animationDurationUpdate: 250,
    grid: { top: 14, right: 16, bottom: 26, left: 36 },
    tooltip: {
      trigger: 'axis',
      backgroundColor: COLOR.surface,
      borderColor: COLOR.lineStrong,
      borderWidth: 1,
      padding: [8, 10],
      textStyle: { color: COLOR.ink, fontSize: 12, fontFamily: CHART_MONO },
      axisPointer: { type: 'line', lineStyle: { color: COLOR.lineStrong, width: 1 } },
      formatter: (params: unknown) => {
        const list = (Array.isArray(params) ? params : [params]) as TooltipParam[];
        const row = rows[list[0]?.dataIndex ?? -1];
        if (!row) return '';
        return (
          `<div style="min-width:168px">` +
          `<div style="font-size:11px;color:${COLOR.inkMuted}">${formatUtcStamp(row.timestamp)} UTC</div>` +
          tooltipRow('安全威胁', formatCount(row.security), COLOR.security) +
          tooltipRow('隐私侵犯', formatCount(row.privacy), COLOR.privacy) +
          `</div>`
        );
      },
    },
    xAxis: {
      type: 'time',
      axisLine: { lineStyle: { color: COLOR.line } },
      axisTick: { show: false },
      splitLine: { show: false },
      axisLabel: {
        color: COLOR.inkFaint,
        fontFamily: CHART_MONO,
        fontSize: 10,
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
      axisLabel: { color: COLOR.inkFaint, fontFamily: CHART_MONO, fontSize: 10 },
      splitLine: { lineStyle: { color: COLOR.line, type: 'dashed' } },
    },
    series: [
      {
        name: '安全威胁',
        type: 'line',
        smooth: 0.12,
        showSymbol,
        symbol: 'circle',
        symbolSize: 5,
        lineStyle: { color: COLOR.security, width: 1.75 },
        itemStyle: { color: COLOR.security, borderColor: COLOR.surface, borderWidth: 1 },
        areaStyle: area(COLOR.security),
        data: rows.map((row) => [row.epoch, row.security]),
      },
      {
        name: '隐私侵犯',
        type: 'line',
        smooth: 0.12,
        showSymbol,
        symbol: 'circle',
        symbolSize: 5,
        lineStyle: { color: COLOR.privacy, width: 1.75 },
        itemStyle: { color: COLOR.privacy, borderColor: COLOR.surface, borderWidth: 1 },
        areaStyle: area(COLOR.privacy),
        data: rows.map((row) => [row.epoch, row.privacy]),
      },
    ],
  };
}

function buildResourceOption(items: TopSensitiveResource[]): EChartsOption | null {
  if (items.length === 0) return null;

  return {
    animationDuration: 250,
    animationDurationUpdate: 250,
    grid: { top: 6, right: 36, bottom: 22, left: 6, containLabel: true },
    tooltip: {
      trigger: 'axis',
      backgroundColor: COLOR.surface,
      borderColor: COLOR.lineStrong,
      borderWidth: 1,
      padding: [8, 10],
      textStyle: { color: COLOR.ink, fontSize: 12, fontFamily: CHART_MONO },
      axisPointer: { type: 'shadow', shadowStyle: { color: 'rgba(148, 163, 184, 0.07)' } },
      formatter: (params: unknown) => {
        const list = (Array.isArray(params) ? params : [params]) as TooltipParam[];
        const item = items[list[0]?.dataIndex ?? -1];
        if (!item) return '';
        const domain = item.risk_domain as RiskDomain;
        return (
          `<div style="max-width:320px">` +
          `<div style="font-size:12px;color:${COLOR.ink};word-break:break-all">${escapeHtml(item.resource_target)}</div>` +
          `<div style="margin-top:4px;font-size:11px;color:${COLOR.inkMuted}">资源类型 ${escapeHtml(item.resource_type)}</div>` +
          tooltipRow(RISK_DOMAIN_LABELS[domain] ?? domain, `${formatCount(item.count)} 次`, DOMAIN_COLORS[domain] ?? COLOR.inkFaint) +
          `</div>`
        );
      },
    },
    xAxis: {
      type: 'value',
      minInterval: 1,
      axisLine: { show: false },
      axisTick: { show: false },
      axisLabel: { color: COLOR.inkFaint, fontFamily: CHART_MONO, fontSize: 10 },
      splitLine: { lineStyle: { color: COLOR.line, type: 'dashed' } },
    },
    yAxis: {
      type: 'category',
      inverse: true,
      data: items.map((item) => truncateMiddle(item.resource_target, RESOURCE_LABEL_CHARS)),
      axisLine: { lineStyle: { color: COLOR.line } },
      axisTick: { show: false },
      axisLabel: {
        color: COLOR.inkMuted,
        fontFamily: CHART_MONO,
        fontSize: 10,
        width: 168,
        overflow: 'truncate',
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
            color: DOMAIN_COLORS[item.risk_domain] ?? SOURCE_FALLBACK_COLOR,
            borderRadius: [0, 2, 2, 0],
          },
        })),
        label: {
          show: true,
          position: 'right',
          distance: 6,
          color: COLOR.inkMuted,
          fontFamily: CHART_MONO,
          fontSize: 10,
          formatter: '{c}',
        },
      },
    ],
  };
}

function buildSourceOption(items: SourceShare[], total: number): EChartsOption | null {
  if (items.length === 0) return null;

  return {
    animationDuration: 250,
    tooltip: {
      trigger: 'item',
      backgroundColor: COLOR.surface,
      borderColor: COLOR.lineStrong,
      borderWidth: 1,
      padding: [8, 10],
      textStyle: { color: COLOR.ink, fontSize: 12, fontFamily: CHART_MONO },
      formatter: (params: unknown) => {
        const param = params as TooltipParam;
        const item = items[param.dataIndex ?? -1];
        if (!item) return '';
        return (
          `<div style="min-width:140px">` +
          `<div style="font-size:11px;color:${COLOR.inkMuted}">${escapeHtml(item.source_type)}</div>` +
          tooltipRow('事件数', formatCount(item.count), sourceColor(item.source_type)) +
          tooltipRow('占比', `${(item.ratio * 100).toFixed(1)}%`) +
          `</div>`
        );
      },
    },
    title: {
      text: formatCount(total),
      subtext: '归一化事件',
      left: 'center',
      top: 'center',
      itemGap: 2,
      textStyle: { color: COLOR.ink, fontFamily: CHART_MONO, fontSize: 20, fontWeight: 600 },
      subtextStyle: { color: COLOR.inkFaint, fontSize: 10 },
    },
    series: [
      {
        name: '日志源',
        type: 'pie',
        radius: ['64%', '88%'],
        center: ['50%', '50%'],
        label: { show: false },
        labelLine: { show: false },
        itemStyle: { borderColor: COLOR.surface, borderWidth: 2 },
        emphasis: { scaleSize: 4 },
        data: items.map((item) => ({
          name: item.source_type,
          value: item.count,
          itemStyle: { color: sourceColor(item.source_type) },
        })),
      },
    ],
  };
}

/* ------------------------------------------------------------------ */
/* 数据加载：防抖 + 最小间隔 + 丢弃过期响应                              */
/* ------------------------------------------------------------------ */

interface DashboardData {
  overview: DashboardOverview | null;
  alerts: Alert[];
  alertsTotal: number;
  /** 首次加载（尚无任何数据可展示） */
  initialLoading: boolean;
  /** 后续刷新（保留旧数据，仅做指示） */
  refreshing: boolean;
  error: string | null;
  reload: () => void;
}

function useDashboardData(batchId: string | null, dataVersion: number): DashboardData {
  const [overview, setOverview] = useState<DashboardOverview | null>(null);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [alertsTotal, setAlertsTotal] = useState(0);
  const [initialLoading, setInitialLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);

  /** 请求序号：只采纳最后一次请求的结果，慢响应不会覆盖新数据。 */
  const requestRef = useRef(0);
  const lastFetchAtRef = useRef(0);
  const lastBatchRef = useRef<string | null | undefined>(undefined);
  /** 本轮防抖的起点：连续高频推送超过 MAX_REFRESH_WAIT_MS 就强制取一次数。 */
  const pendingSinceRef = useRef<number | null>(null);

  const load = useCallback(async (target: string | null) => {
    const requestId = ++requestRef.current;
    lastFetchAtRef.current = Date.now();
    setRefreshing(true);
    try {
      const [nextOverview, page] = await Promise.all([
        getDashboardOverview(target),
        listAlerts({ batch_id: target ?? undefined, page: 1, page_size: ALERT_PAGE_SIZE }),
      ]);
      if (requestId !== requestRef.current) return;
      setOverview(nextOverview);
      setAlerts(page.items);
      setAlertsTotal(page.total);
      setError(null);
    } catch (cause) {
      if (requestId !== requestRef.current) return;
      setError(cause instanceof Error ? cause.message : '态势数据加载失败');
    } finally {
      if (requestId === requestRef.current) {
        setInitialLoading(false);
        setRefreshing(false);
      }
    }
  }, []);

  useEffect(() => {
    // 切换批次属于「口径变化」，立即取数；dataVersion 抖动（回放推送）走防抖 + 最小间隔
    const batchChanged = lastBatchRef.current !== batchId;
    lastBatchRef.current = batchId;

    const now = Date.now();
    if (batchChanged || pendingSinceRef.current === null) pendingSinceRef.current = now;
    const sinceFetch = now - lastFetchAtRef.current;
    let wait = batchChanged ? 0 : Math.max(REFRESH_DEBOUNCE_MS, MIN_REFRESH_GAP_MS - sinceFetch);
    if (!batchChanged && now - pendingSinceRef.current >= MAX_REFRESH_WAIT_MS) wait = 0;

    const timer = window.setTimeout(() => {
      pendingSinceRef.current = null;
      void load(batchId);
    }, wait);
    return () => window.clearTimeout(timer);
  }, [batchId, dataVersion, load]);

  const reload = useCallback(() => {
    void load(batchId);
  }, [batchId, load]);

  return { overview, alerts, alertsTotal, initialLoading, refreshing, error, reload };
}

/* ------------------------------------------------------------------ */
/* 局部部件                                                             */
/* ------------------------------------------------------------------ */

interface KpiCardProps {
  label: string;
  value: string;
  unit?: string;
  /** 数值语义色；缺省用正文色（0 告警等中性场景不硬套红 / 紫） */
  valueClassName?: string;
  badge?: ReactNode;
  children?: ReactNode;
}

function KpiCard({ label, value, unit, valueClassName, badge, children }: KpiCardProps) {
  return (
    <section className="panel flex flex-col gap-2.5 p-4">
      <div className="flex items-center justify-between gap-2">
        <h2 className="text-[12px] text-ink-muted">{label}</h2>
        {badge}
      </div>
      <div className="flex items-baseline gap-1.5">
        <span
          className={cx(
            'mono text-[26px] font-semibold leading-none tracking-tight',
            valueClassName ?? 'text-ink',
          )}
        >
          {value}
        </span>
        {unit ? <span className="mono text-[11px] text-ink-faint">{unit}</span> : null}
      </div>
      {children ? <div className="mt-auto">{children}</div> : null}
    </section>
  );
}

/** SSE 实时收到的告警标记：翠绿脉动点 + 细边框标签。 */
function LiveTag() {
  return (
    <span
      className="inline-flex items-center gap-1 rounded border border-baseline/40 bg-baseline/10 px-1.5 py-0.5 text-[10px] font-medium leading-none text-emerald-300"
      title="本次会话经 SSE 实时收到"
    >
      <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-baseline" aria-hidden="true" />
      实时
    </span>
  );
}

interface Notice {
  tone: 'info' | 'error';
  text: string;
}

/* ------------------------------------------------------------------ */
/* 页面                                                                 */
/* ------------------------------------------------------------------ */

export function DashboardPage() {
  const navigate = useNavigate();
  const {
    selectedBatchId,
    setSelectedBatchId,
    batches,
    dataVersion,
    liveAlerts,
    activeReplay,
    startScenarioReplay,
  } = useSoc();

  const { overview, alerts, alertsTotal, initialLoading, refreshing, error, reload } =
    useDashboardData(selectedBatchId, dataVersion);

  const [demoPending, setDemoPending] = useState(false);
  const [notice, setNotice] = useState<Notice | null>(null);

  // 操作反馈 8 秒后自动收起，不长期占位
  useEffect(() => {
    if (!notice) return;
    const timer = window.setTimeout(() => setNotice(null), 8_000);
    return () => window.clearTimeout(timer);
  }, [notice]);

  const startDemo = useCallback(async () => {
    setDemoPending(true);
    try {
      const session = await startScenarioReplay(DEMO_SCENARIO_ID, DEMO_SPEED);
      setSelectedBatchId(session.batch_id);
      setNotice({
        tone: 'info',
        text: `已启动 ${DEMO_SPEED}x 剧本回放并切换到新批次，规则命中会实时推送到告警流`,
      });
    } catch (cause) {
      setNotice({
        tone: 'error',
        text: cause instanceof Error ? cause.message : '启动演示回放失败',
      });
    } finally {
      setDemoPending(false);
    }
  }, [setSelectedBatchId, startScenarioReplay]);

  const replayActive =
    activeReplay != null && (activeReplay.status === 'running' || activeReplay.status === 'paused');

  /* ---------------------------- 派生数据 ---------------------------- */

  const scope = useMemo(() => {
    const batch = batches.find((item) => item.batch_id === selectedBatchId) ?? null;
    if (!selectedBatchId) {
      return {
        label: '全局汇总',
        detail: `${batches.length} 个批次`,
        title: '统计全部历史批次',
      };
    }
    if (!batch) {
      return {
        label: `批次 ${selectedBatchId.slice(0, 8)}`,
        detail: '批次列表同步中',
        title: selectedBatchId,
      };
    }
    return {
      label: batch.name,
      detail: `${batch.batch_id.slice(0, 8)} · 事件 ${formatCount(batch.total_events)} · 告警 ${formatCount(batch.total_alerts)}`,
      title: `${batch.name}（${batch.batch_id}）`,
    };
  }, [batches, selectedBatchId]);

  const hasData = overview != null && overview.total_events > 0;

  /** SSE 实时告警同样跟随统计口径：选中批次时不混入其他批次。 */
  const scopedLiveAlerts = useMemo(
    () => liveAlerts.filter((alert) => !selectedBatchId || alert.batch_id === selectedBatchId),
    [liveAlerts, selectedBatchId],
  );

  const scopedLiveIds = useMemo(
    () => new Set(scopedLiveAlerts.map((alert) => alert.alert_id)),
    [scopedLiveAlerts],
  );

  const stream = useMemo(() => {
    const merged = [
      ...scopedLiveAlerts,
      ...alerts.filter((alert) => !scopedLiveIds.has(alert.alert_id)),
    ];
    return merged
      .sort((a, b) => Date.parse(b.first_seen) - Date.parse(a.first_seen))
      .slice(0, STREAM_LIMIT);
  }, [alerts, scopedLiveAlerts, scopedLiveIds]);

  /** 当前流里真正来自 SSE 的条数（用于面板计数）。 */
  const liveCount = stream.filter((alert) => scopedLiveIds.has(alert.alert_id)).length;

  const timelineRows = useMemo(() => toTimelineRows(overview?.timeline ?? []), [overview]);
  const timelineOption = useMemo(() => buildTimelineOption(timelineRows), [timelineRows]);
  const resourceOption = useMemo(
    () => buildResourceOption(overview?.top_sensitive_resources ?? []),
    [overview],
  );
  const sourceOption = useMemo(
    () => buildSourceOption(overview?.source_distribution ?? [], overview?.total_events ?? 0),
    [overview],
  );

  const score = overview?.security_score ?? 0;
  const scoreMeta =
    score >= 85
      ? {
          label: '良好',
          bar: 'bg-baseline',
          chip: 'border-baseline/40 bg-baseline/10 text-emerald-300',
          value: 'text-baseline',
        }
      : score >= 60
        ? {
            label: '需关注',
            bar: 'bg-caution',
            chip: 'border-caution/40 bg-caution/10 text-amber-300',
            value: 'text-caution',
          }
        : {
            label: '危急',
            bar: 'bg-security-critical',
            chip: 'border-security-critical/40 bg-security-critical/10 text-rose-300',
            value: 'text-security-critical',
          };

  const securityAlerts = overview?.security_alerts ?? 0;
  const privacyAlerts = overview?.privacy_alerts ?? 0;
  const highSeverity = overview?.high_severity_incidents ?? 0;
  const alertTotal = securityAlerts + privacyAlerts;
  const exportBatchId = selectedBatchId ?? undefined;

  /* ------------------------------ 渲染 ------------------------------ */

  return (
    <div className="space-y-3">
      {/* 顶部紧凑动作栏：统计口径 + 演示回放 + 接入 / 导出入口 */}
      <section className="panel">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-2 px-4 py-2.5">
          <div className="flex min-w-0 items-center gap-2">
            <span className="eyebrow">统计口径</span>
            <span className="truncate text-[13px] font-medium text-ink" title={scope.title}>
              {scope.label}
            </span>
            <span className="mono hidden text-[11px] text-ink-faint md:inline">{scope.detail}</span>
            {selectedBatchId ? (
              <button
                type="button"
                onClick={() => setSelectedBatchId(null)}
                className="shrink-0 text-[11px] text-info hover:underline"
              >
                切回全局
              </button>
            ) : null}
          </div>

          <div className="ml-auto flex flex-wrap items-center gap-2">
            {refreshing ? (
              <span className="mono flex items-center gap-1 text-[11px] text-ink-faint">
                <RefreshCw className="h-3 w-3 animate-spin" aria-hidden="true" />
                刷新中
              </span>
            ) : null}
            {overview ? (
              <span className="mono hidden text-[11px] text-ink-faint xl:inline">
                更新于 {formatUtcClock(overview.generated_at)} UTC
              </span>
            ) : null}

            {replayActive ? (
              <Link to="/ingest" className="btn btn-primary">
                回放进行中 · 前往控制
                <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
              </Link>
            ) : (
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => void startDemo()}
                disabled={demoPending}
              >
                <Play className="h-3.5 w-3.5" aria-hidden="true" />
                {demoPending ? '正在启动…' : '一键演示回放'}
              </button>
            )}

            <Link to="/ingest" className="btn">
              日志接入
            </Link>

            {hasData ? (
              <div className="flex items-center gap-1">
                <span className="eyebrow hidden xl:inline">导出报告</span>
                <a
                  className="btn"
                  href={getReportExportUrl({ format: 'markdown', batch_id: exportBatchId })}
                  title="导出当前口径的 Markdown 审计报告"
                >
                  <Download className="h-3.5 w-3.5" aria-hidden="true" />
                  Markdown
                </a>
                <a
                  className="btn"
                  href={getReportExportUrl({ format: 'html', batch_id: exportBatchId })}
                  title="导出当前口径的 HTML 审计报告"
                >
                  HTML
                </a>
              </div>
            ) : null}
          </div>
        </div>

        {notice ? (
          <p
            className={cx(
              'flex items-center gap-2 border-t border-line px-4 py-2 text-[11px]',
              notice.tone === 'error' ? 'text-security-critical' : 'text-ink-muted',
            )}
          >
            <span
              className={cx(
                'h-1.5 w-1.5 shrink-0 rounded-full',
                notice.tone === 'error' ? 'bg-security-critical' : 'bg-info',
              )}
              aria-hidden="true"
            />
            {notice.text}
          </p>
        ) : null}

        {error ? (
          <div className="flex flex-wrap items-center gap-2 border-t border-line px-4 py-2 text-[11px] text-security-critical">
            <span>态势数据加载失败：{error}</span>
            <button type="button" className="btn" onClick={reload}>
              重试
            </button>
          </div>
        ) : null}
      </section>

      {initialLoading && !overview ? (
        /* 首帧：还没有任何可展示的数据，只给克制的加载占位 */
        <section className="panel flex items-center justify-center gap-2.5 px-6 py-16">
          <span
            className="h-4 w-4 animate-spin rounded-full border-2 border-line border-t-info"
            aria-hidden="true"
          />
          <span className="mono text-[11px] text-ink-faint">正在读取态势数据…</span>
        </section>
      ) : !hasData ? (
        /* 空态：不画 0 值 KPI 与空图，只给可执行的下一步 */
        <section className="panel px-6 py-14">
          <div className="mx-auto flex max-w-xl flex-col items-center text-center">
            <span className="eyebrow">{replayActive ? '回放进行中' : '尚无分析数据'}</span>
            <h2 className="mt-2 text-[16px] font-medium text-ink">
              {replayActive
                ? '首批事件落库后自动呈现态势'
                : '启动一次剧本回放，观察完整检测链路'}
            </h2>
            <p className="mt-2 text-[12px] leading-relaxed text-ink-muted">
              {replayActive
                ? '回放正在按时间流式写入日志，规则命中会经 SSE 实时推送；可前往「日志接入与回放」查看进度与控制。'
                : '当前统计口径下没有任何归一化事件。回放会流式写入 auth.log / syslog / audit.log 并实时推送命中告警；也可以直接上传离线日志或接入 Android logcat。'}
            </p>
            <div className="mt-5 flex flex-wrap items-center justify-center gap-2">
              {replayActive ? (
                <Link to="/ingest" className="btn btn-primary">
                  查看回放进度
                  <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                </Link>
              ) : (
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={() => void startDemo()}
                  disabled={demoPending}
                >
                  <Play className="h-3.5 w-3.5" aria-hidden="true" />
                  {demoPending ? '正在启动…' : '一键启动答辩剧本回放'}
                </button>
              )}
              <Link to="/ingest" className="btn">
                前往日志接入与回放
                <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
              </Link>
            </div>
            <p className="mono mt-4 text-[11px] text-ink-faint">
              {DEMO_SCENARIO_ID} · {DEMO_SPEED}x 倍速 · 覆盖 SSH 爆破 → 提权 → 隐私文件窃取
            </p>
          </div>
        </section>
      ) : (
        <>
          {/* 4 枚 KPI */}
          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
            <KpiCard
              label="综合安全评分"
              value={formatCount(score)}
              unit="/ 100"
              valueClassName={scoreMeta.value}
              badge={
                <span
                  className={cx(
                    'inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[11px] font-medium leading-none',
                    scoreMeta.chip,
                  )}
                >
                  <span className={cx('h-1.5 w-1.5 rounded-full', scoreMeta.bar)} aria-hidden="true" />
                  {scoreMeta.label}
                </span>
              }
            >
              <div className="h-1.5 w-full overflow-hidden rounded-full bg-surface-raised">
                <div
                  className={cx('h-full rounded-full transition-[width] duration-500', scoreMeta.bar)}
                  style={{ width: `${Math.max(0, Math.min(100, score))}%` }}
                />
              </div>
              <p className="mt-2 text-[11px] text-ink-faint">
                越高越安全 · 按告警与高危事件扣分
              </p>
            </KpiCard>

            <KpiCard
              label="归一化事件总量"
              value={formatCount(overview?.total_events ?? 0)}
              unit="条事件"
              badge={<span className="chip">{overview?.source_distribution.length ?? 0} 个日志源</span>}
            >
              <ul className="flex flex-wrap gap-x-3 gap-y-1">
                {(overview?.source_distribution ?? []).map((item) => (
                  <li key={item.source_type} className="flex items-center gap-1.5">
                    <span
                      className="h-2 w-2 shrink-0 rounded-sm"
                      style={{ backgroundColor: sourceColor(item.source_type) }}
                      aria-hidden="true"
                    />
                    <span className="mono text-[11px] text-ink-muted">{item.source_type}</span>
                    <span className="mono text-[11px] text-ink">{formatCount(item.count)}</span>
                  </li>
                ))}
              </ul>
            </KpiCard>

            <KpiCard
              label="安全威胁告警"
              value={formatCount(securityAlerts)}
              unit="条"
              valueClassName={securityAlerts > 0 ? 'text-security-critical' : 'text-ink'}
              badge={
                <span
                  className={cx(
                    'inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[11px] font-medium leading-none',
                    highSeverity > 0
                      ? 'border-security-high/40 bg-security-high/10 text-orange-300'
                      : 'border-line bg-surface-raised text-ink-faint',
                  )}
                  title="severity 为 high / critical 的事件（Incident）数量"
                >
                  高危事件 {formatCount(highSeverity)}
                </span>
              }
            >
              <p className="text-[11px] text-ink-faint">
                规则域：爆破登录 · 提权 · 异常进程执行
              </p>
            </KpiCard>

            <KpiCard
              label="隐私侵犯告警"
              value={formatCount(privacyAlerts)}
              unit="条"
              valueClassName={privacyAlerts > 0 ? 'text-privacy-sensitive' : 'text-ink'}
              badge={
                <span className="inline-flex items-center gap-1 rounded border border-privacy-magenta/40 bg-privacy-magenta/10 px-1.5 py-0.5 text-[11px] font-medium leading-none text-pink-300">
                  行为级采集
                </span>
              }
            >
              <p className="text-[11px] text-ink-faint">
                按进程读取凭证 / 文档 / 摄像头等行为判定，不依赖敏感词
              </p>
            </KpiCard>
          </div>

          {/* 趋势 + 实时告警流 */}
          <div className="grid gap-3 xl:grid-cols-12">
            <section className={cx('panel flex flex-col xl:col-span-7', PRIMARY_ROW_HEIGHT)}>
              <div className="panel-head">
                <div className="min-w-0">
                  <h2 className="panel-title">双域风险趋势</h2>
                  <p className="panel-note">
                    {alertTotal > 0
                      ? '按时间桶聚合规则命中告警数，时间轴为 UTC'
                      : '当前口径无告警，退化为按风险事件计数，时间轴为 UTC'}
                  </p>
                </div>
                <div className="flex shrink-0 items-center gap-3">
                  <span className="flex items-center gap-1.5 text-[11px] text-ink-muted">
                    <span className="h-2 w-2 rounded-full bg-security-critical" aria-hidden="true" />
                    安全威胁
                    <span className="mono text-ink">{formatCount(securityAlerts)}</span>
                  </span>
                  <span className="flex items-center gap-1.5 text-[11px] text-ink-muted">
                    <span className="h-2 w-2 rounded-full bg-privacy-sensitive" aria-hidden="true" />
                    隐私侵犯
                    <span className="mono text-ink">{formatCount(privacyAlerts)}</span>
                  </span>
                </div>
              </div>
              <div className="min-h-0 flex-1 px-2 pb-2">
                <EChartBox
                  option={timelineOption}
                  height="100%"
                  loading={initialLoading}
                  emptyTitle="当前口径没有安全或隐私风险事件"
                  emptyHint="基线批次只有正常运维行为时，规则零命中属于预期结果"
                />
              </div>
            </section>

            <section className={cx('panel flex flex-col xl:col-span-5', PRIMARY_ROW_HEIGHT)}>
              <div className="panel-head">
                <div className="min-w-0">
                  <h2 className="panel-title">实时告警流</h2>
                  <p className="panel-note">
                    SSE 实时 {formatCount(liveCount)} 条 · 当前口径落库 {formatCount(alertsTotal)} 条
                  </p>
                </div>
                <Link to="/incidents" className="shrink-0 text-[11px] text-info hover:underline">
                  全部事件 →
                </Link>
              </div>
              {stream.length === 0 ? (
                <div className="flex min-h-0 flex-1 flex-col items-center justify-center gap-2 px-6 text-center">
                  <p className="text-[12px] text-ink-muted">当前口径暂无告警</p>
                  <p className="text-[11px] leading-relaxed text-ink-faint">
                    启动剧本回放后，规则命中会经 SSE 实时推送到这里
                  </p>
                </div>
              ) : (
                <div className="min-h-0 flex-1 overflow-y-auto">
                  {stream.map((alert) => {
                    const isLive = scopedLiveIds.has(alert.alert_id);
                    return (
                      <Link
                        key={alert.alert_id}
                        to={
                          alert.incident_id
                            ? `/incidents?id=${encodeURIComponent(alert.incident_id)}`
                            : '/incidents'
                        }
                        className="group block border-b border-line px-4 py-2.5 transition-colors last:border-b-0 hover:bg-surface-raised/40"
                      >
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="mono text-[11px] text-ink-faint">
                            {formatUtcStamp(alert.first_seen)}
                          </span>
                          {isLive ? <LiveTag /> : null}
                          <SeverityBadge severity={alert.severity} />
                          <RiskDomainBadge riskDomain={alert.risk_domain} />
                          <span className="mono ml-auto text-[10px] text-ink-faint">
                            {alert.rule_id}
                            {alert.event_count > 1 ? ` ×${alert.event_count}` : ''}
                          </span>
                        </div>
                        <p className="mt-1.5 text-[12px] font-medium leading-snug text-ink group-hover:text-info">
                          {alert.title}
                        </p>
                        <p
                          className="mono mt-1 truncate text-[11px] text-ink-muted"
                          title={`${alert.actor_summary} → ${alert.target_summary}`}
                        >
                          {alert.actor_summary}
                          <span className="text-ink-faint"> → </span>
                          {alert.target_summary}
                        </p>
                      </Link>
                    );
                  })}
                </div>
              )}
            </section>
          </div>

          {/* 敏感资源 + 来源占比 + Top 攻击源 IP */}
          <div className="grid gap-3 lg:grid-cols-12">
            <section
              className={cx('panel flex flex-col lg:col-span-6 xl:col-span-4', SECONDARY_ROW_HEIGHT)}
            >
              <div className="panel-head">
                <div className="min-w-0">
                  <h2 className="panel-title">Top 受访敏感资源</h2>
                  <p className="panel-note">按受访次数排序，悬停查看完整路径与资源类型</p>
                </div>
                <div className="hidden shrink-0 items-center gap-2.5 text-[11px] text-ink-muted sm:flex">
                  <span className="flex items-center gap-1">
                    <span className="h-2 w-2 rounded-sm bg-security-critical" aria-hidden="true" />
                    安全
                  </span>
                  <span className="flex items-center gap-1">
                    <span className="h-2 w-2 rounded-sm bg-privacy-sensitive" aria-hidden="true" />
                    隐私
                  </span>
                  <span className="flex items-center gap-1">
                    <span className="h-2 w-2 rounded-sm bg-baseline" aria-hidden="true" />
                    基线
                  </span>
                </div>
              </div>
              <div className="min-h-0 flex-1 px-2 pb-2">
                <EChartBox
                  option={resourceOption}
                  height="100%"
                  loading={initialLoading}
                  emptyTitle="当前口径没有受访敏感资源"
                  emptyHint="敏感资源包含非中性风险域事件，以及文件 / 设备类目标"
                />
              </div>
            </section>

            <section
              className={cx('panel flex flex-col lg:col-span-6 xl:col-span-3', SECONDARY_ROW_HEIGHT)}
            >
              <div className="panel-head">
                <div className="min-w-0">
                  <h2 className="panel-title">日志源占比</h2>
                  <p className="panel-note">按归一化事件计数</p>
                </div>
              </div>
              <div className="min-h-0 flex-1 px-3 pb-3">
                <div className="h-[168px]">
                  <EChartBox
                    option={sourceOption}
                    height="100%"
                    loading={initialLoading}
                    emptyTitle="暂无日志源分布"
                  />
                </div>
                <ul className="mt-2 space-y-1.5">
                  {(overview?.source_distribution ?? []).map((item) => (
                    <li key={item.source_type} className="flex items-center gap-2 text-[11px]">
                      <span
                        className="h-2 w-2 shrink-0 rounded-sm"
                        style={{ backgroundColor: sourceColor(item.source_type) }}
                        aria-hidden="true"
                      />
                      <span className="mono text-ink-muted">{item.source_type}</span>
                      <span className="mono ml-auto text-ink">{formatCount(item.count)}</span>
                      <span className="mono w-12 text-right text-ink-faint">
                        {(item.ratio * 100).toFixed(1)}%
                      </span>
                    </li>
                  ))}
                </ul>
              </div>
            </section>

            <section
              className={cx('panel flex flex-col lg:col-span-12 xl:col-span-5', SECONDARY_ROW_HEIGHT)}
            >
              <div className="panel-head">
                <div className="min-w-0">
                  <h2 className="panel-title">Top 攻击源 IP</h2>
                  <p className="panel-note">点击 IP 跳转原始日志检索（按该 IP 过滤）</p>
                </div>
                <span className="mono shrink-0 text-[11px] text-ink-faint">
                  {(overview?.top_source_ips.length ?? 0) > 0
                    ? `Top ${overview?.top_source_ips.length}`
                    : '—'}
                </span>
              </div>
              {(overview?.top_source_ips.length ?? 0) === 0 ? (
                <div className="flex min-h-0 flex-1 flex-col items-center justify-center gap-2 px-6 text-center">
                  <p className="text-[12px] text-ink-muted">当前口径没有带来源 IP 的事件</p>
                  <p className="text-[11px] leading-relaxed text-ink-faint">
                    仅网络类事件（SSH 登录等）会记录 source_ip
                  </p>
                </div>
              ) : (
                <div className="min-h-0 flex-1 overflow-y-auto">
                  <table className="w-full border-collapse">
                    <thead>
                      <tr className="border-b border-line">
                        <th className="table-head">攻击源 IP</th>
                        <th className="table-head">风险域</th>
                        <th className="table-head text-right">命中数</th>
                        <th className="table-head text-right">最近出现（UTC）</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(overview?.top_source_ips ?? []).map((item) => (
                        <tr
                          key={item.source_ip}
                          onClick={() => navigate(`/logs?q=${encodeURIComponent(item.source_ip)}`)}
                          className="cursor-pointer border-b border-line transition-colors last:border-b-0 hover:bg-surface-raised/40"
                        >
                          <td className="table-cell py-2">
                            <Link
                              to={`/logs?q=${encodeURIComponent(item.source_ip)}`}
                              onClick={(event) => event.stopPropagation()}
                              className="mono text-ink hover:text-info"
                              title={`在原始日志中检索 ${item.source_ip}`}
                            >
                              {item.source_ip}
                            </Link>
                          </td>
                          <td className="table-cell py-2">
                            <span className="flex items-center gap-1.5">
                              <span
                                className={cx(
                                  'h-1.5 w-1.5 shrink-0 rounded-full',
                                  DOMAIN_DOT_CLASS[item.risk_domain] ?? 'bg-ink-faint',
                                )}
                                aria-hidden="true"
                              />
                              <span className="text-[11px] text-ink-muted">
                                {RISK_DOMAIN_LABELS[item.risk_domain] ?? item.risk_domain}
                              </span>
                            </span>
                          </td>
                          <td className="table-cell mono py-2 text-right">{formatCount(item.count)}</td>
                          <td className="table-cell mono py-2 text-right text-ink-muted">
                            {formatUtcStamp(item.last_seen)}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>
          </div>
        </>
      )}
    </div>
  );
}
