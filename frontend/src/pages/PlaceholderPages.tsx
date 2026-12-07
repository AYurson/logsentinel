import { useEffect, useMemo, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import * as echarts from 'echarts/core';
import { BarChart, GraphChart, LineChart } from 'echarts/charts';
import { GridComponent, TooltipComponent } from 'echarts/components';
import { CanvasRenderer } from 'echarts/renderers';
import type { EChartsOption } from 'echarts';
import {
  ArrowRight,
  Check,
  ChevronRight,
  Copy,
  FileCode2,
  FileText,
  FileUp,
  Inbox,
  Pause,
  Play,
  RotateCcw,
  Search,
  Terminal,
} from 'lucide-react';
import type { LucideIcon } from 'lucide-react';
import type {
  GraphNodeCategory,
  ReplaySpeed,
  RiskDomain,
  Severity,
  SourceType,
} from '../types/api';
import { SEVERITY_ORDER, SOURCE_TYPES } from '../types/api';

/**
 * Phase 1 占位骨架：5 个路由页面的结构与视觉统一，但不含业务数据。
 * 设计原则：
 * - 页面只呈现「职责 + 结构 + 数据契约」，不伪造任何指标或日志；
 * - 语义色只用于风险域与级别：security（红 / 橙）、privacy（紫 / 洋红）、baseline（绿）、info（蓝）；
 * - 所有技术标识（ID / IP / PID / 路径 / 接口路径）使用等宽字体；
 * - 图表用真实 ECharts 坐标轴渲染空态，Phase 4 只需注入数据即可复用。
 */

echarts.use([LineChart, BarChart, GraphChart, GridComponent, TooltipComponent, CanvasRenderer]);

/* ------------------------------------------------------------------ */
/* 图表空态                                                             */
/* ------------------------------------------------------------------ */

const CHART_MONO = '"JetBrains Mono", "IBM Plex Mono", Menlo, Consolas, monospace';
const AXIS_LABEL = { color: '#7C8799', fontFamily: CHART_MONO, fontSize: 10 };
const AXIS_LINE = { lineStyle: { color: '#1F2937' } };
const SPLIT_LINE = { lineStyle: { color: '#1F2937', type: 'dashed' as const } };
const TOOLTIP = {
  backgroundColor: '#111827',
  borderColor: '#1F2937',
  borderWidth: 1,
  textStyle: { color: '#F3F4F6', fontSize: 12, fontFamily: CHART_MONO },
};

interface ChartFrameProps {
  option: EChartsOption;
  emptyLabel: string;
  ariaLabel: string;
  /** 固定高度（像素）；省略时在 flex 容器中自适应撑满 */
  height?: number;
}

/** ECharts 容器：负责实例生命周期与尺寸自适应，并叠加空态说明。 */
function ChartFrame({ option, emptyLabel, ariaLabel, height }: ChartFrameProps) {
  const containerRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const element = containerRef.current;
    if (!element) return;

    const chart = echarts.init(element, undefined, { renderer: 'canvas' });
    chart.setOption(option);

    const observer = new ResizeObserver(() => chart.resize());
    observer.observe(element);

    return () => {
      observer.disconnect();
      chart.dispose();
    };
  }, [option]);

  return (
    <div
      className={`relative flex flex-col ${height ? 'shrink-0' : 'min-h-[220px] flex-1'}`}
      style={height ? { height } : undefined}
    >
      <div ref={containerRef} className="min-h-0 flex-1" role="img" aria-label={ariaLabel} />
      <div className="pointer-events-none absolute inset-0 flex items-center justify-center">
        <span className="mono rounded border border-dashed border-line-strong bg-canvas/90 px-2.5 py-1 text-[11px] text-ink-faint">
          {emptyLabel}
        </span>
      </div>
    </div>
  );
}

/** 近 24 小时双域趋势：固定时间窗与纵轴刻度，空态下坐标轴依然可读。 */
function useTrendOption(): EChartsOption {
  return useMemo(() => {
    const end = new Date();
    end.setMinutes(0, 0, 0);
    const start = end.getTime() - 24 * 60 * 60 * 1000;

    return {
      animation: false,
      grid: { top: 12, right: 16, bottom: 24, left: 32 },
      tooltip: { ...TOOLTIP, trigger: 'axis' },
      xAxis: {
        type: 'time',
        min: start,
        max: end.getTime(),
        axisLine: AXIS_LINE,
        axisTick: { show: false },
        axisLabel: { ...AXIS_LABEL, hideOverlap: true },
        splitLine: { show: false },
      },
      yAxis: {
        type: 'value',
        min: 0,
        max: 4,
        interval: 1,
        axisLine: { show: false },
        axisTick: { show: false },
        axisLabel: AXIS_LABEL,
        splitLine: SPLIT_LINE,
      },
      series: [
        {
          name: '安全威胁',
          type: 'line',
          data: [],
          showSymbol: false,
          lineStyle: { color: '#F43F5E', width: 1.5 },
          itemStyle: { color: '#F43F5E' },
        },
        {
          name: '隐私侵犯',
          type: 'line',
          data: [],
          showSymbol: false,
          lineStyle: { color: '#A855F7', width: 1.5 },
          itemStyle: { color: '#A855F7' },
        },
      ],
    };
  }, []);
}

const BAR_OPTION: EChartsOption = {
  animation: false,
  grid: { top: 4, right: 12, bottom: 20, left: 8, containLabel: true },
  tooltip: { ...TOOLTIP, trigger: 'axis', axisPointer: { type: 'shadow' } },
  xAxis: {
    type: 'value',
    min: 0,
    max: 4,
    interval: 1,
    axisLine: { show: false },
    axisTick: { show: false },
    axisLabel: AXIS_LABEL,
    splitLine: SPLIT_LINE,
  },
  yAxis: {
    type: 'category',
    data: [],
    axisLine: AXIS_LINE,
    axisTick: { show: false },
    axisLabel: { ...AXIS_LABEL, color: '#9CA3AF' },
  },
  series: [
    {
      name: '受访次数',
      type: 'bar',
      data: [],
      barMaxWidth: 10,
      itemStyle: { color: '#A855F7', borderRadius: [0, 2, 2, 0] },
    },
  ],
};

const GRAPH_CATEGORIES = [
  { key: 'ip', label: '攻击源 IP', color: '#F43F5E' },
  { key: 'user', label: '账号', color: '#38BDF8' },
  { key: 'process', label: '进程', color: '#F97316' },
  { key: 'file', label: '敏感文件', color: '#A855F7' },
  { key: 'device', label: '隐私设备', color: '#EC4899' },
] as const satisfies readonly { key: GraphNodeCategory; label: string; color: string }[];

const GRAPH_OPTION: EChartsOption = {
  animation: false,
  tooltip: { show: false },
  series: [
    {
      type: 'graph',
      layout: 'force',
      roam: true,
      data: [],
      links: [],
      categories: GRAPH_CATEGORIES.map((category) => ({
        name: category.label,
        itemStyle: { color: category.color },
      })),
      force: { repulsion: 140, edgeLength: 90 },
      label: { show: true, color: '#F3F4F6', fontFamily: CHART_MONO, fontSize: 11 },
      lineStyle: { color: '#2C384B', width: 1, curveness: 0.15 },
    },
  ],
};

/* ------------------------------------------------------------------ */
/* 通用部件                                                             */
/* ------------------------------------------------------------------ */

type Tone = 'neutral' | 'info' | 'security' | 'privacy' | 'baseline';

const TONE_DOT: Record<Tone, string> = {
  neutral: 'bg-ink-faint',
  info: 'bg-info',
  security: 'bg-security-critical',
  privacy: 'bg-privacy-sensitive',
  baseline: 'bg-baseline',
};

interface PanelProps {
  title: string;
  note?: string;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
  bodyClassName?: string;
}

function Panel({
  title,
  note,
  actions,
  children,
  className = '',
  bodyClassName = 'p-4',
}: PanelProps) {
  return (
    <section className={`panel flex min-w-0 flex-col ${className}`}>
      <header className="panel-head">
        <div className="min-w-0">
          <h2 className="panel-title">{title}</h2>
          {note && <p className="panel-note">{note}</p>}
        </div>
        {actions && <div className="flex shrink-0 items-center gap-2">{actions}</div>}
      </header>
      <div className={`min-w-0 flex-1 ${bodyClassName}`}>{children}</div>
    </section>
  );
}

/** 接入阶段标记：说明该模块何时由占位切换为真实实现。 */
function PhaseBadge({ children }: { children: ReactNode }) {
  return (
    <span className="mono inline-flex shrink-0 items-center whitespace-nowrap rounded border border-dashed border-line-strong px-1.5 py-0.5 text-[10px] leading-none text-ink-faint">
      {children}
    </span>
  );
}

interface EmptyHintProps {
  icon: LucideIcon;
  title: string;
  detail?: string;
  className?: string;
}

function EmptyHint({ icon: Icon, title, detail, className = '' }: EmptyHintProps) {
  return (
    <div
      className={`flex flex-col items-center justify-center gap-2 rounded-md border border-dashed border-line px-4 py-8 text-center ${className}`}
    >
      <Icon className="h-4 w-4 text-ink-faint" strokeWidth={1.5} aria-hidden="true" />
      <p className="text-[12px] text-ink-muted">{title}</p>
      {detail && <p className="mono text-[11px] text-ink-faint">{detail}</p>}
    </div>
  );
}

interface KpiTileProps {
  label: string;
  /** 暂无数据时传 `—`，由调用方显式声明，避免出现看似真实的 0 */
  value?: string;
  unit: string;
  /** 对应 DashboardOverview 字段名 */
  field: string;
  tone: Tone;
  hint: string;
}

function KpiTile({ label, value = '—', unit, field, tone, hint }: KpiTileProps) {
  const isEmpty = value === '—';
  return (
    <div className="panel px-4 py-3.5">
      <div className="flex items-center justify-between gap-2">
        <span className="flex items-center gap-2 text-[12px] text-ink-muted">
          <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${TONE_DOT[tone]}`} aria-hidden="true" />
          {label}
        </span>
        <span className="mono text-[10px] text-ink-faint">{unit}</span>
      </div>
      <p
        className={`mono mt-3 text-[28px] font-medium leading-none tracking-tight ${
          isEmpty ? 'text-ink-faint' : 'text-ink'
        }`}
      >
        {value}
      </p>
      <div className="mt-3 flex items-center justify-between gap-2 text-[11px] text-ink-faint">
        <code className="mono truncate">{field}</code>
        <span className="shrink-0">{hint}</span>
      </div>
    </div>
  );
}

type DomainKey = RiskDomain | 'mixed';

const DOMAIN_META: Record<DomainKey, { label: string; className: string; dots: string[] }> = {
  security: {
    label: '安全威胁',
    className: 'border-security-critical/40 bg-security-critical/10 text-security-critical',
    dots: ['bg-security-critical'],
  },
  privacy: {
    label: '隐私侵犯',
    className: 'border-privacy-sensitive/40 bg-privacy-sensitive/10 text-privacy-sensitive',
    dots: ['bg-privacy-sensitive'],
  },
  neutral: {
    label: '正常基线',
    className: 'border-baseline/30 bg-baseline/10 text-baseline',
    dots: ['bg-baseline'],
  },
  mixed: {
    label: '安全 + 隐私',
    className: 'border-line-strong bg-surface-raised text-ink',
    dots: ['bg-security-critical', 'bg-privacy-sensitive'],
  },
};

/** 风险域标签：安全红与隐私紫是全站唯一区分两类风险的语义色。 */
function DomainTag({ domain }: { domain: DomainKey }) {
  const meta = DOMAIN_META[domain];
  return (
    <span
      className={`inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded border px-1.5 py-0.5 text-[11px] leading-none ${meta.className}`}
    >
      {meta.dots.map((dot) => (
        <span key={dot} className={`h-1.5 w-1.5 rounded-full ${dot}`} aria-hidden="true" />
      ))}
      {meta.label}
    </span>
  );
}

const SEVERITY_META: Record<Severity, { label: string; className: string; dot: string }> = {
  critical: {
    label: '危急',
    className: 'border-security-critical/40 bg-security-critical/10 text-security-critical',
    dot: 'bg-security-critical',
  },
  high: {
    label: '高危',
    className: 'border-security-high/40 bg-security-high/10 text-security-high',
    dot: 'bg-security-high',
  },
  medium: {
    label: '中危',
    className: 'border-caution/40 bg-caution/10 text-caution',
    dot: 'bg-caution',
  },
  low: {
    label: '低危',
    className: 'border-line-strong bg-surface-raised text-ink-muted',
    dot: 'bg-ink-faint',
  },
  info: {
    label: '信息',
    className: 'border-info/30 bg-info/10 text-info',
    dot: 'bg-info',
  },
};

function SeverityBadge({ severity }: { severity: Severity }) {
  const meta = SEVERITY_META[severity];
  return (
    <span
      className={`inline-flex items-center whitespace-nowrap rounded border px-1.5 py-0.5 text-[11px] leading-none ${meta.className}`}
    >
      {meta.label}
    </span>
  );
}

interface Column {
  key: string;
  label: string;
  className?: string;
}

function TableShell({
  columns,
  minWidth,
  children,
}: {
  columns: Column[];
  minWidth?: number;
  children: ReactNode;
}) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full border-collapse" style={minWidth ? { minWidth } : undefined}>
        <thead>
          <tr className="border-b border-line">
            {columns.map((column) => (
              <th key={column.key} scope="col" className={`table-head ${column.className ?? ''}`}>
                {column.label}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-line/60">{children}</tbody>
      </table>
    </div>
  );
}

function EmptyRow({ colSpan, icon, title, detail }: EmptyHintProps & { colSpan: number }) {
  return (
    <tr>
      <td colSpan={colSpan} className="px-4 py-4">
        <EmptyHint icon={icon} title={title} detail={detail} />
      </td>
    </tr>
  );
}

function CopyButton({ text }: { text: string }) {
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!copied) return;
    const timer = window.setTimeout(() => setCopied(false), 1600);
    return () => window.clearTimeout(timer);
  }, [copied]);

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
    } catch {
      setCopied(false);
    }
  };

  return (
    <button type="button" onClick={() => void copy()} className="btn px-2 py-1" aria-label="复制示例">
      {copied ? (
        <Check className="h-3 w-3 text-baseline" aria-hidden="true" />
      ) : (
        <Copy className="h-3 w-3" aria-hidden="true" />
      )}
      {copied ? '已复制' : '复制'}
    </button>
  );
}

/* ------------------------------------------------------------------ */
/* 数据契约面板                                                         */
/* ------------------------------------------------------------------ */

type HttpMethod = 'GET' | 'POST' | 'PATCH' | 'DELETE' | 'SSE';

interface EndpointSpec {
  method: HttpMethod;
  path: string;
  note: string;
}

const METHOD_CLASS: Record<HttpMethod, string> = {
  GET: 'text-ink-muted',
  POST: 'text-info',
  PATCH: 'text-caution',
  DELETE: 'text-security-critical',
  SSE: 'text-baseline',
};

/** 页面底部统一的数据契约说明：接口路径与 TS 类型一一对应，便于 Phase 3 / 4 联调。 */
function ContractPanel({ endpoints, types }: { endpoints: EndpointSpec[]; types: string[] }) {
  return (
    <Panel
      title="数据契约"
      note="接口与类型以 docs/architecture.md 第 7 节、src/types/api.ts 为准"
      actions={<PhaseBadge>Phase 3 接入</PhaseBadge>}
    >
      <div className="grid gap-6 lg:grid-cols-[minmax(0,1fr)_280px]">
        <ul className="divide-y divide-line/60">
          {endpoints.map((endpoint) => (
            <li
              key={`${endpoint.method} ${endpoint.path}`}
              className="grid grid-cols-[48px_minmax(0,1fr)] items-baseline gap-x-3 gap-y-1 py-2 first:pt-0 last:pb-0 sm:grid-cols-[48px_auto_minmax(0,1fr)]"
            >
              <span
                className={`mono inline-flex h-4 w-12 items-center justify-center rounded border border-line text-[10px] leading-none ${METHOD_CLASS[endpoint.method]}`}
              >
                {endpoint.method}
              </span>
              <code className="mono break-all text-[12px] text-ink sm:break-normal sm:whitespace-nowrap">
                {endpoint.path}
              </code>
              <span className="col-start-2 text-[12px] leading-relaxed text-ink-muted sm:col-start-3">
                {endpoint.note}
              </span>
            </li>
          ))}
        </ul>
        <div>
          <p className="eyebrow mb-2">Types</p>
          <div className="flex flex-wrap gap-1.5">
            {types.map((type) => (
              <span key={type} className="chip">
                {type}
              </span>
            ))}
          </div>
        </div>
      </div>
    </Panel>
  );
}

/* ------------------------------------------------------------------ */
/* 1. 态势总览                                                          */
/* ------------------------------------------------------------------ */

function TrendLegend() {
  return (
    <div className="flex items-center gap-3 text-[11px] text-ink-muted">
      <span className="flex items-center gap-1.5">
        <span className="h-0.5 w-3 bg-security-critical" aria-hidden="true" />
        安全威胁
      </span>
      <span className="flex items-center gap-1.5">
        <span className="h-0.5 w-3 bg-privacy-sensitive" aria-hidden="true" />
        隐私侵犯
      </span>
    </div>
  );
}

const DEMO_STEPS = [
  { step: '01', label: '三源解析', detail: 'auth · syslog · auditd' },
  { step: '02', label: '规则检测', detail: 'single · threshold' },
  { step: '03', label: '跨源关联', detail: 'correlation' },
  { step: '04', label: '告警流与图谱刷新', detail: 'SSE' },
];

export function DashboardPage() {
  const trendOption = useTrendOption();

  return (
    <div className="space-y-4">
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <KpiTile
          label="安全风险评分"
          unit="0 – 100"
          field="security_score"
          tone="info"
          hint="越高越安全"
        />
        <KpiTile
          label="归一化事件总量"
          unit="条"
          field="total_events"
          tone="neutral"
          hint="解析后入库"
        />
        <KpiTile
          label="安全告警"
          unit="条"
          field="security_alerts"
          tone="security"
          hint="Security 域"
        />
        <KpiTile
          label="隐私侵犯"
          unit="条"
          field="privacy_alerts"
          tone="privacy"
          hint="Privacy 域"
        />
      </div>

      <div className="grid gap-4 xl:grid-cols-12">
        <Panel
          className="xl:col-span-8"
          title="安全 / 隐私事件趋势"
          note="近 24 小时 · 按事件时间分桶"
          actions={<TrendLegend />}
          bodyClassName="flex flex-col px-4 pb-4 pt-3"
        >
          <ChartFrame
            option={trendOption}
            emptyLabel="暂无趋势数据"
            ariaLabel="安全与隐私事件时间趋势图（暂无数据）"
          />
        </Panel>

        <div className="grid gap-4 xl:col-span-4">
          <Panel
            title="敏感资源受访 Top"
            note="按 resource_target 聚合"
            bodyClassName="px-4 pb-4 pt-3"
          >
            <ChartFrame
              option={BAR_OPTION}
              height={132}
              emptyLabel="暂无资源访问记录"
              ariaLabel="敏感资源受访次数柱状图（暂无数据）"
            />
          </Panel>
          <Panel title="日志源占比" note="source_distribution">
            <div className="grid grid-cols-2 gap-2">
              {SOURCE_TYPES.map((source) => (
                <div
                  key={source}
                  className="flex items-center justify-between rounded border border-line bg-canvas px-2.5 py-2"
                >
                  <span className="mono text-[11px] text-ink-muted">{source}</span>
                  <span className="mono text-[12px] text-ink-faint">—</span>
                </div>
              ))}
            </div>
          </Panel>
        </div>
      </div>

      <div className="grid gap-4 xl:grid-cols-12">
        <Panel
          className="xl:col-span-8"
          title="实时告警流"
          note="订阅 /api/v1/stream/events · alert_created"
          actions={<span className="chip">SSE</span>}
          bodyClassName="flex flex-col p-0"
        >
          <div className="overflow-x-auto border-b border-line">
            <div className="grid min-w-[520px] grid-cols-[88px_56px_84px_88px_minmax(0,1fr)] gap-2 px-4 py-2 text-[11px] text-ink-faint">
              <span>时间</span>
              <span>级别</span>
              <span>风险域</span>
              <span>规则</span>
              <span>标题</span>
            </div>
          </div>
          <div className="flex flex-1 items-center p-4">
            <EmptyHint
              className="w-full"
              icon={Inbox}
              title="等待告警推送"
              detail="启动剧本回放后，命中的规则告警将按时间倒序滚动显示"
            />
          </div>
        </Panel>

        <Panel
          className="xl:col-span-4"
          title="答辩演示回放"
          note="一键回放 scenario_intrusion_privacy"
          actions={<PhaseBadge>Phase 3 接入</PhaseBadge>}
        >
          <ol className="space-y-1.5">
            {DEMO_STEPS.map((item) => (
              <li
                key={item.step}
                className="flex items-center justify-between gap-2 rounded border border-line bg-canvas px-2.5 py-1.5"
              >
                <span className="flex items-center gap-2 text-[12px] text-ink">
                  <span className="mono text-[10px] text-ink-faint">{item.step}</span>
                  {item.label}
                </span>
                <span className="mono text-[11px] text-ink-faint">{item.detail}</span>
              </li>
            ))}
          </ol>
          <button
            type="button"
            disabled
            title="Phase 3 接入 POST /api/v1/replay/start"
            className="btn btn-primary mt-4 w-full justify-center py-2"
          >
            <Play className="h-3.5 w-3.5" aria-hidden="true" />
            启动演示回放（5x）
          </button>
        </Panel>
      </div>

      <ContractPanel
        endpoints={[
          {
            method: 'GET',
            path: '/api/v1/dashboard/overview?batch_id=',
            note: '风险评分、事件量、双域告警数、时间分布、Top 攻击源 IP、Top 敏感资源、日志源占比',
          },
          {
            method: 'SSE',
            path: '/api/v1/stream/events',
            note: 'replay_progress / alert_created / incident_updated / replay_completed 实时增量',
          },
          { method: 'GET', path: '/api/v1/batches', note: '顶部批次选择器的数据源' },
        ]}
        types={['DashboardOverview', 'TimelinePoint', 'Alert', 'SSEEvent', 'BatchSummary']}
      />
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* 2. 日志接入与回放                                                    */
/* ------------------------------------------------------------------ */

interface ScenarioPreview {
  id: string;
  summary: string;
  scale: string;
  domain: DomainKey;
  sources: SourceType[];
  expectedRules: string[];
  expectation: string;
}

/** 剧本信息取自 docs/architecture.md 10 节；Phase 3 由 GET /api/v1/replay/scenarios 接管。 */
const SCENARIOS: ScenarioPreview[] = [
  {
    id: 'scenario_intrusion_privacy',
    summary: 'SSH 爆破 → 登录成功 → sudo 提权 → 批量读取 SSH 私钥与个人文档',
    scale: '≈ 450 行',
    domain: 'mixed',
    sources: ['auth', 'syslog', 'auditd'],
    expectedRules: ['SEC-001', 'SEC-002', 'SEC-003', 'PRIV-001', 'PRIV-002', 'PRIV-004'],
    expectation: '关联为 1 条 Critical 跨三源 Incident',
  },
  {
    id: 'scenario_stealth_privacy',
    summary: '异常 cron 拉起伪装进程 media-syncd → 窃取浏览器凭证 → 访问摄像头与音频设备',
    scale: '≈ 320 行',
    domain: 'privacy',
    sources: ['auth', 'syslog', 'auditd'],
    expectedRules: ['SEC-005', 'PRIV-001', 'PRIV-003', 'PRIV-005'],
    expectation: '关联为 1 条 Critical 纯隐私侵犯 Incident',
  },
  {
    id: 'scenario_normal_baseline',
    summary: '正常密钥登录、常规 sudo、零散单次输错密码（未达爆破阈值）',
    scale: '≈ 300 行',
    domain: 'neutral',
    sources: ['auth', 'syslog', 'auditd'],
    expectedRules: [],
    expectation: '0 条高危告警，用于证明低误报',
  },
];

const REPLAY_SPEEDS: { label: string; value: ReplaySpeed }[] = [
  { label: '1x', value: 1 },
  { label: '5x', value: 5 },
  { label: '20x', value: 20 },
  { label: '瞬时', value: 0 },
];

const DEFAULT_SPEED: ReplaySpeed = 5;

const CURL_EXAMPLE = `curl -X POST http://127.0.0.1:8000/api/v1/ingest/push \\
  -H 'Content-Type: application/json' \\
  -d '{
    "platform": "linux",
    "source_type": "auth",
    "host": "prod-web-01",
    "lines": [
      "Dec  1 02:14:09 prod-web-01 sshd[4821]: Failed password for alice from 185.220.101.45 port 51234 ssh2"
    ]
  }'`;

function ScenarioCard({ scenario }: { scenario: ScenarioPreview }) {
  return (
    <article className="rounded-md border border-line bg-canvas p-3.5">
      <div className="flex items-start justify-between gap-3">
        <h3 className="mono min-w-0 truncate text-[12px] font-medium text-ink">{scenario.id}</h3>
        <DomainTag domain={scenario.domain} />
      </div>
      <p className="mt-2 text-[12px] leading-relaxed text-ink-muted">{scenario.summary}</p>

      <dl className="mt-3 grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-1 text-[11px]">
        <dt className="text-ink-faint">规模</dt>
        <dd className="mono text-ink-muted">
          {scenario.scale} · {scenario.sources.join(' / ')}
        </dd>
        <dt className="text-ink-faint">预期</dt>
        <dd className="text-ink-muted">{scenario.expectation}</dd>
      </dl>

      {scenario.expectedRules.length > 0 && (
        <div className="mt-2.5 flex flex-wrap gap-1">
          {scenario.expectedRules.map((ruleId) => (
            <span key={ruleId} className="chip">
              {ruleId}
            </span>
          ))}
        </div>
      )}

      <div className="mt-3 flex flex-wrap items-center gap-2 border-t border-line pt-3">
        <div className="flex items-center gap-1" aria-label="回放倍速">
          {REPLAY_SPEEDS.map((speed) => (
            <span
              key={speed.value}
              className={`mono rounded border px-1.5 py-0.5 text-[11px] leading-none ${
                speed.value === DEFAULT_SPEED
                  ? 'border-info/40 bg-info/10 text-info'
                  : 'border-line text-ink-faint'
              }`}
            >
              {speed.label}
            </span>
          ))}
        </div>
        <div className="ml-auto flex items-center gap-1.5">
          <button
            type="button"
            disabled
            title="Phase 3 接入 POST /api/v1/replay/start"
            className="btn"
          >
            <Play className="h-3 w-3" aria-hidden="true" />
            开始
          </button>
          <button type="button" disabled title="Phase 3 接入" className="btn">
            <Pause className="h-3 w-3" aria-hidden="true" />
            暂停
          </button>
          <button type="button" disabled title="Phase 3 接入" className="btn">
            <RotateCcw className="h-3 w-3" aria-hidden="true" />
            重置
          </button>
        </div>
      </div>

      <div className="mt-3 flex items-center gap-3">
        <div
          className="h-1 flex-1 overflow-hidden rounded-full bg-line"
          role="progressbar"
          aria-valuenow={0}
          aria-valuemin={0}
          aria-valuemax={100}
          aria-label={`${scenario.id} 回放进度`}
        >
          <div className="h-full w-0 bg-info" />
        </div>
        <span className="mono text-[11px] text-ink-faint">0 / — 行</span>
      </div>
    </article>
  );
}

const BATCH_COLUMNS: Column[] = [
  { key: 'batch', label: '批次 ID' },
  { key: 'mode', label: '模式' },
  { key: 'status', label: '状态' },
  { key: 'events', label: '事件数' },
  { key: 'alerts', label: '告警数' },
  { key: 'created', label: '创建时间' },
];

export function IngestPage() {
  return (
    <div className="space-y-4">
      <div className="grid gap-4 xl:grid-cols-12">
        <Panel
          className="xl:col-span-5"
          title="内置仿真剧本"
          note="datasets/scenarios · generator.py 固定种子生成"
          actions={<PhaseBadge>Phase 3 接入</PhaseBadge>}
        >
          <div className="space-y-3">
            {SCENARIOS.map((scenario) => (
              <ScenarioCard key={scenario.id} scenario={scenario} />
            ))}
          </div>
        </Panel>

        <div className="grid gap-4 xl:col-span-7">
          <Panel
            title="离线日志上传"
            note="POST /api/v1/ingest/upload · multipart/form-data"
            actions={<PhaseBadge>Phase 3 接入</PhaseBadge>}
          >
            <div className="flex min-h-[148px] flex-col items-center justify-center gap-2 rounded-md border border-dashed border-line-strong bg-canvas px-4 py-6 text-center">
              <FileUp className="h-5 w-5 text-ink-faint" strokeWidth={1.5} aria-hidden="true" />
              <p className="text-[13px] text-ink">拖拽日志文件到此处，或点击选择文件</p>
              <p className="text-[11px] text-ink-muted">
                支持一次上传多个文件；source_type=auto 时按内容自动识别来源
              </p>
              <div className="mt-1 flex flex-wrap justify-center gap-1">
                <span className="chip">auth.log</span>
                <span className="chip">syslog</span>
                <span className="chip">audit.log</span>
                <span className="chip border-dashed">logcat · 二期</span>
              </div>
            </div>
          </Panel>

          <Panel
            title="HTTP 上报接口"
            note="POST /api/v1/ingest/push · 供外部采集脚本与二期 Android 推送端接入"
          >
            <details className="group">
              <summary className="flex cursor-pointer items-center gap-2 text-[12px] text-ink-muted hover:text-ink">
                <ChevronRight
                  className="h-3.5 w-3.5 text-ink-faint transition-transform group-open:rotate-90"
                  aria-hidden="true"
                />
                <Terminal className="h-3.5 w-3.5 text-ink-faint" aria-hidden="true" />
                curl 调试示例
              </summary>
              <div className="relative mt-3">
                <pre className="code-block pr-20">{CURL_EXAMPLE}</pre>
                <div className="absolute right-2 top-2">
                  <CopyButton text={CURL_EXAMPLE} />
                </div>
              </div>
            </details>
          </Panel>

          <Panel
            title="历史分析批次"
            note="GET /api/v1/batches · 每次回放或上传对应一个 batch_id"
            actions={
              <button
                type="button"
                disabled
                title="Phase 3 接入 DELETE /api/v1/batches/{batch_id}"
                className="btn"
              >
                清空重置
              </button>
            }
            bodyClassName="p-0"
          >
            <TableShell columns={BATCH_COLUMNS} minWidth={640}>
              <EmptyRow
                colSpan={BATCH_COLUMNS.length}
                icon={Inbox}
                title="暂无分析批次"
                detail="回放或上传完成后在此列出"
              />
            </TableShell>
          </Panel>
        </div>
      </div>

      <ContractPanel
        endpoints={[
          { method: 'GET', path: '/api/v1/replay/scenarios', note: '三套内置剧本的简介、事件数与预期触发场景' },
          { method: 'POST', path: '/api/v1/replay/start', note: '{ scenario_id, speed: 1 | 5 | 20 | 0 }，0 为极速全量导入' },
          { method: 'POST', path: '/api/v1/replay/{session_id}/pause · resume · stop', note: '回放控制' },
          { method: 'POST', path: '/api/v1/ingest/upload', note: '多文件上传，同步完成解析、检测与关联' },
          { method: 'POST', path: '/api/v1/ingest/push', note: '标准 JSON 上报：{ platform, source_type, host, lines }' },
          { method: 'GET', path: '/api/v1/batches · DELETE /api/v1/batches/{batch_id}', note: '历史批次查询与一键清空' },
        ]}
        types={[
          'ScenarioManifest',
          'ReplayStartRequest',
          'ReplaySession',
          'IngestUploadResult',
          'IngestPushRequest',
          'BatchSummary',
        ]}
      />
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* 3. 安全与隐私事件                                                    */
/* ------------------------------------------------------------------ */

const CHAIN_STAGES: { step: string; label: string; source: string; rules: string; tone: Tone }[] = [
  { step: '01', label: '初始访问', source: 'auth', rules: 'SEC-001 · SEC-002', tone: 'security' },
  {
    step: '02',
    label: '提权 / 恶意执行',
    source: 'auth · syslog',
    rules: 'SEC-003 · SEC-004',
    tone: 'security',
  },
  { step: '03', label: '隐私资源采集', source: 'auditd', rules: 'PRIV-001 · PRIV-003', tone: 'privacy' },
];

function ChainStage({
  step,
  label,
  source,
  rules,
  tone,
}: {
  step: string;
  label: string;
  source: string;
  rules: string;
  tone: Tone;
}) {
  return (
    <div className="min-w-0 rounded-md border border-line bg-canvas p-3">
      <div className="flex items-center gap-2">
        <span className="mono text-[10px] text-ink-faint">{step}</span>
        <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${TONE_DOT[tone]}`} aria-hidden="true" />
        <span className="truncate text-[12px] font-medium text-ink">{label}</span>
      </div>
      <p className="mono mt-2 text-[11px] text-ink-muted">{source}</p>
      <p className="mono mt-0.5 truncate text-[10px] text-ink-faint">{rules}</p>
    </div>
  );
}

export function IncidentsPage() {
  return (
    <div className="space-y-4">
      <div className="panel flex flex-wrap items-center gap-x-4 gap-y-2 px-3 py-2.5">
        <div className="flex items-center gap-1" aria-label="风险域筛选">
          <button type="button" disabled className="btn btn-active">
            全部
          </button>
          <button type="button" disabled className="btn">
            <span className="h-1.5 w-1.5 rounded-full bg-security-critical" aria-hidden="true" />
            安全威胁
          </button>
          <button type="button" disabled className="btn">
            <span className="h-1.5 w-1.5 rounded-full bg-privacy-sensitive" aria-hidden="true" />
            隐私侵犯
          </button>
        </div>

        <span className="hidden h-4 w-px bg-line sm:block" aria-hidden="true" />

        <div className="flex items-center gap-1.5" aria-label="级别筛选">
          <span className="text-[11px] text-ink-faint">级别</span>
          {SEVERITY_ORDER.map((severity) => (
            <span key={severity} className="chip">
              <span
                className={`h-1.5 w-1.5 rounded-full ${SEVERITY_META[severity].dot}`}
                aria-hidden="true"
              />
              {SEVERITY_META[severity].label}
            </span>
          ))}
        </div>

        <span className="hidden h-4 w-px bg-line sm:block" aria-hidden="true" />

        <span className="chip">状态 · 全部</span>

        <div className="ml-auto flex items-center gap-2">
          <span className="text-[11px] text-ink-faint">导出审计报告</span>
          <button
            type="button"
            disabled
            title="Phase 3 接入 GET /api/v1/reports/export?format=markdown"
            className="btn"
          >
            <FileText className="h-3.5 w-3.5" aria-hidden="true" />
            Markdown
          </button>
          <button
            type="button"
            disabled
            title="Phase 3 接入 GET /api/v1/reports/export?format=html"
            className="btn"
          >
            <FileCode2 className="h-3.5 w-3.5" aria-hidden="true" />
            HTML
          </button>
        </div>
      </div>

      <div className="grid gap-4 xl:grid-cols-12">
        <Panel
          className="xl:col-span-5"
          title="事件列表"
          note="GET /api/v1/incidents · 按级别与最近命中时间排序"
          actions={<PhaseBadge>Phase 3 接入</PhaseBadge>}
          bodyClassName="flex flex-col p-4"
        >
          <EmptyHint
            className="flex-1"
            icon={Inbox}
            title="暂无 Incident"
            detail="回放结束后，跨日志关联出的事件将在此列出"
          />
        </Panel>

        <Panel
          className="xl:col-span-7"
          title="事件详情"
          note="选择事件后展示攻击链、关系图谱、证据与研判；以下为结构预览"
          actions={<PhaseBadge>Phase 4 接入</PhaseBadge>}
        >
          <div className="space-y-5">
            <section>
              <p className="eyebrow mb-2">跨日志攻击链 · 预期阶段</p>
              <div className="grid gap-2 md:grid-cols-[minmax(0,1fr)_auto_minmax(0,1fr)_auto_minmax(0,1fr)] md:items-center">
                <ChainStage {...CHAIN_STAGES[0]} />
                <ArrowRight className="hidden h-3.5 w-3.5 text-ink-faint md:block" aria-hidden="true" />
                <ChainStage {...CHAIN_STAGES[1]} />
                <ArrowRight className="hidden h-3.5 w-3.5 text-ink-faint md:block" aria-hidden="true" />
                <ChainStage {...CHAIN_STAGES[2]} />
              </div>
            </section>

            <section className="border-t border-line pt-4">
              <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                <p className="eyebrow">主体-资源关系图谱</p>
                <div className="flex flex-wrap items-center gap-3">
                  {GRAPH_CATEGORIES.map((category) => (
                    <span key={category.key} className="flex items-center gap-1.5 text-[11px] text-ink-muted">
                      <span
                        className="h-2 w-2 rounded-full"
                        style={{ backgroundColor: category.color }}
                        aria-hidden="true"
                      />
                      {category.label}
                    </span>
                  ))}
                </div>
              </div>
              <div className="rounded-md border border-line bg-canvas p-2">
                <ChartFrame
                  option={GRAPH_OPTION}
                  height={208}
                  emptyLabel="选择事件后渲染关系图谱"
                  ariaLabel="主体-资源关系图谱（暂无数据）"
                />
              </div>
            </section>

            <section className="border-t border-line pt-4">
              <p className="eyebrow mb-2">研判来源</p>
              <div className="flex flex-wrap items-center gap-2">
                <span className="chip border-info/30 text-info">AI 研判 · OpenAI 兼容</span>
                <span className="chip">本地模板研判 · 离线兜底</span>
                <span className="text-[11px] text-ink-faint">
                  无 API Key、网络不可达或 15 秒超时时自动降级
                </span>
              </div>
            </section>
          </div>
        </Panel>
      </div>

      <ContractPanel
        endpoints={[
          { method: 'GET', path: '/api/v1/incidents', note: '按 batch_id / risk_domain / severity / status 分页筛选' },
          { method: 'GET', path: '/api/v1/incidents/{incident_id}', note: '事件详情、跨日志攻击链时间线与原始日志证据' },
          { method: 'GET', path: '/api/v1/incidents/{incident_id}/graph', note: 'ECharts Graph 所需的 nodes / links / categories' },
          { method: 'PATCH', path: '/api/v1/incidents/{incident_id}/status', note: '处置状态流转' },
          { method: 'POST', path: '/api/v1/incidents/{incident_id}/analyze', note: 'AI 研判，不可用时自动降级为模板研判' },
          { method: 'GET', path: '/api/v1/reports/export', note: 'format=markdown|html，导出完整审计报告' },
        ]}
        types={[
          'Incident',
          'IncidentDetail',
          'AttackChainStep',
          'EvidenceLine',
          'IncidentGraph',
          'IncidentAnalysis',
          'ReportFormat',
        ]}
      />
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* 4. 原始日志检索                                                      */
/* ------------------------------------------------------------------ */

const LOG_COLUMNS: Column[] = [
  { key: 'time', label: '时间 (UTC)' },
  { key: 'source', label: '来源' },
  { key: 'host', label: '主机' },
  { key: 'actor', label: '主体 · 进程 / PID' },
  { key: 'action', label: '动作' },
  { key: 'target', label: '目标资源' },
  { key: 'domain', label: '风险域' },
  { key: 'outcome', label: '结果' },
];

const EVENT_FIELDS: { field: string; type: string }[] = [
  { field: 'event_id', type: 'uuid' },
  { field: 'batch_id', type: 'str' },
  { field: 'timestamp', type: 'datetime · UTC' },
  { field: 'platform', type: 'linux | android' },
  { field: 'source_type', type: 'auth | syslog | auditd | logcat' },
  { field: 'host', type: 'str' },
  { field: 'actor_user', type: 'str | null' },
  { field: 'actor_process', type: 'str | null' },
  { field: 'actor_pid', type: 'int | null' },
  { field: 'source_ip', type: 'str | null' },
  { field: 'action', type: 'ActionType' },
  { field: 'resource_type', type: 'ResourceType' },
  { field: 'resource_target', type: 'str | null' },
  { field: 'outcome', type: 'success | failure | unknown' },
  { field: 'risk_domain', type: 'security | privacy | neutral' },
  { field: 'severity_hint', type: 'Severity' },
  { field: 'metadata', type: 'dict' },
  { field: 'raw_log', type: 'text' },
  { field: 'line_number', type: 'int' },
];

const METADATA_EXAMPLE = `{
  "syscall": "openat",
  "tty": "pts/0"
}`;

const LOG_QUERY_PARAMS = [
  'batch_id',
  'source_type',
  'risk_domain',
  'action',
  'q',
  'page',
  'page_size',
];

export function LogsPage() {
  return (
    <div className="space-y-4">
      <div className="panel flex flex-wrap items-center gap-3 px-3 py-2.5">
        <div className="relative min-w-[240px] flex-1">
          <Search
            className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-ink-faint"
            aria-hidden="true"
          />
          <input
            type="search"
            disabled
            className="field pl-8"
            placeholder="检索原始日志关键字、IP、路径或进程名"
            aria-label="日志关键字"
          />
        </div>
        <div className="flex items-center gap-1" aria-label="来源筛选">
          {SOURCE_TYPES.map((source) => (
            <button key={source} type="button" disabled className="chip disabled:cursor-not-allowed">
              {source}
            </button>
          ))}
        </div>
        <div className="flex items-center gap-1" aria-label="风险域筛选">
          <button type="button" disabled className="chip disabled:cursor-not-allowed">
            <span className="h-1.5 w-1.5 rounded-full bg-security-critical" aria-hidden="true" />
            security
          </button>
          <button type="button" disabled className="chip disabled:cursor-not-allowed">
            <span className="h-1.5 w-1.5 rounded-full bg-privacy-sensitive" aria-hidden="true" />
            privacy
          </button>
        </div>
        <button type="button" disabled title="Phase 3 接入 GET /api/v1/logs" className="btn btn-primary">
          检索
        </button>
      </div>

      <Panel
        title="归一化事件"
        note="GET /api/v1/logs · 多条件分页检索"
        actions={<PhaseBadge>Phase 3 接入</PhaseBadge>}
        bodyClassName="p-0"
      >
        <TableShell columns={LOG_COLUMNS} minWidth={920}>
          <EmptyRow
            colSpan={LOG_COLUMNS.length}
            icon={Inbox}
            title="暂无归一化事件"
            detail="选择批次并执行检索后在此显示"
          />
        </TableShell>
      </Panel>

      <div className="grid gap-4 xl:grid-cols-12">
        <Panel
          className="xl:col-span-7"
          title="字段契约 · NormalizedEvent"
          note="三源解析后统一落库，Linux 与二期 Android 共用同一结构"
        >
          <dl className="grid grid-cols-1 gap-x-8 sm:grid-cols-2">
            {EVENT_FIELDS.map((item) => (
              <div
                key={item.field}
                className="flex items-baseline justify-between gap-3 border-b border-line/60 py-1.5"
              >
                <dt className="mono text-[11px] text-ink">{item.field}</dt>
                <dd className="mono text-right text-[10px] text-ink-faint">{item.type}</dd>
              </div>
            ))}
          </dl>
        </Panel>

        <Panel
          className="xl:col-span-5"
          title="行展开 · 原始日志与 metadata"
          note="点击表格行展开；证据高亮由 highlights 驱动"
        >
          <div className="space-y-4">
            <div>
              <p className="eyebrow mb-1.5">raw_log · line_number</p>
              <div className="code-block text-ink-faint">选中事件后显示完整原始日志行</div>
            </div>
            <div>
              <p className="eyebrow mb-1.5">metadata · JSON</p>
              <pre className="code-block">{METADATA_EXAMPLE}</pre>
              <p className="mt-1.5 text-[11px] text-ink-faint">
                示例取自 docs/architecture.md 3.1 节
              </p>
            </div>
            <div className="border-t border-line pt-4">
              <p className="eyebrow mb-2">检索条件 · LogQuery</p>
              <div className="flex flex-wrap gap-1.5">
                {LOG_QUERY_PARAMS.map((param) => (
                  <span key={param} className="chip">
                    {param}
                  </span>
                ))}
              </div>
            </div>
          </div>
        </Panel>
      </div>

      <ContractPanel
        endpoints={[
          {
            method: 'GET',
            path: '/api/v1/logs',
            note: 'batch_id / source_type / risk_domain / action / q / page / page_size 多条件分页检索',
          },
          { method: 'GET', path: '/api/v1/batches', note: '限定检索范围的批次列表' },
        ]}
        types={['NormalizedEvent', 'LogQuery', 'LogPage', 'Paginated<T>']}
      />
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* 5. 规则管理                                                          */
/* ------------------------------------------------------------------ */

interface RuleCatalogEntry {
  id: string;
  name: string;
  domain: DomainKey;
  severity: Severity;
  type: string;
  sources: string;
}

/** 内置规则清单取自 docs/architecture.md 4.2 节（静态预览）；Phase 3 由 GET /api/v1/rules 接管。 */
const RULE_CATALOG: RuleCatalogEntry[] = [
  {
    id: 'SEC-001',
    name: 'SSH 密码暴力破解（5 分钟 ≥ 5 次失败）',
    domain: 'security',
    severity: 'high',
    type: 'threshold',
    sources: 'auth.log',
  },
  {
    id: 'SEC-002',
    name: '暴力破解后 SSH 登录成功（同一 IP 先爆破后成功）',
    domain: 'security',
    severity: 'critical',
    type: 'correlation / window',
    sources: 'auth.log',
  },
  {
    id: 'SEC-003',
    name: '高危 sudo 提权执行敏感命令',
    domain: 'security',
    severity: 'high',
    type: 'single',
    sources: 'auth.log',
  },
  {
    id: 'SEC-004',
    name: '可疑反弹 Shell / 无文件下载执行',
    domain: 'security',
    severity: 'critical',
    type: 'single',
    sources: 'syslog / auditd',
  },
  {
    id: 'SEC-005',
    name: '异常新增特权账号或修改 sudoers / 持久化定时任务',
    domain: 'security',
    severity: 'medium',
    type: 'single',
    sources: 'auth.log / syslog',
  },
  {
    id: 'PRIV-001',
    name: '读取用户 SSH 私钥或浏览器密码库 / Cookie',
    domain: 'privacy',
    severity: 'critical',
    type: 'single',
    sources: 'auditd',
  },
  {
    id: 'PRIV-002',
    name: '非授权进程读取 /etc/shadow 凭证文件',
    domain: 'privacy',
    severity: 'critical',
    type: 'single',
    sources: 'auditd',
  },
  {
    id: 'PRIV-003',
    name: '后台进程静默访问摄像头 /dev/video* 或音频采集设备',
    domain: 'privacy',
    severity: 'high',
    type: 'single',
    sources: 'auditd / syslog',
  },
  {
    id: 'PRIV-004',
    name: '短时间批量遍历读取用户私有文档目录（60s ≥ 5 次）',
    domain: 'privacy',
    severity: 'high',
    type: 'threshold',
    sources: 'auditd',
  },
  {
    id: 'PRIV-005',
    name: '非交互时间（00:00–06:00）访问隐私目录或压缩打包数据',
    domain: 'privacy',
    severity: 'medium',
    type: 'single',
    sources: 'auditd / syslog',
  },
  {
    id: 'CORR-001',
    name: 'SSH 爆破 / 登录 → 提权 / 恶意执行 → 敏感隐私文件窃取',
    domain: 'mixed',
    severity: 'critical',
    type: 'correlation',
    sources: '跨三源',
  },
  {
    id: 'CORR-002',
    name: '异常后台进程启动 → 窃取用户凭证 + 访问摄像头设备',
    domain: 'privacy',
    severity: 'critical',
    type: 'correlation',
    sources: 'syslog + auditd',
  },
  {
    id: 'ANDR-001',
    name: 'Android 后台静默调用摄像头 / 通讯录权限（二期契约演示）',
    domain: 'privacy',
    severity: 'high',
    type: 'single',
    sources: 'logcat',
  },
];

const RULE_COLUMNS: Column[] = [
  { key: 'id', label: '规则 ID' },
  { key: 'name', label: '规则名称' },
  { key: 'domain', label: '风险域' },
  { key: 'severity', label: '级别' },
  { key: 'type', label: '类型' },
  { key: 'sources', label: '日志源' },
  { key: 'hits', label: '触发次数' },
  { key: 'enabled', label: '启用' },
];

const countBy = (predicate: (rule: RuleCatalogEntry) => boolean) =>
  String(RULE_CATALOG.filter(predicate).length);

export function RulesPage() {
  return (
    <div className="space-y-4">
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <KpiTile
          label="内置规则"
          value={String(RULE_CATALOG.length)}
          unit="条"
          field="GET /api/v1/rules"
          tone="neutral"
          hint="静态预览"
        />
        <KpiTile
          label="Security 域"
          value={countBy((rule) => rule.domain === 'security')}
          unit="条"
          field="risk_domain = security"
          tone="security"
          hint="SEC-001 ~ 005"
        />
        <KpiTile
          label="Privacy 域"
          value={countBy((rule) => rule.domain === 'privacy')}
          unit="条"
          field="risk_domain = privacy"
          tone="privacy"
          hint="PRIV / CORR-002 / ANDR"
        />
        <KpiTile
          label="关联规则"
          value={countBy((rule) => rule.type.startsWith('correlation'))}
          unit="条"
          field="rule_type = correlation"
          tone="info"
          hint="跨日志攻击链"
        />
      </div>

      <Panel
        title="检测规则"
        note="清单取自 docs/architecture.md 4.2 节，仅作结构预览；启停与参数微调在 Phase 3 接入"
        actions={
          <div className="flex items-center gap-1">
            <span className="chip border-info/40 text-info">全部</span>
            <span className="chip">安全</span>
            <span className="chip">隐私</span>
            <span className="chip">关联</span>
          </div>
        }
        bodyClassName="p-0"
      >
        <TableShell columns={RULE_COLUMNS} minWidth={980}>
          {RULE_CATALOG.map((rule) => (
            <tr key={rule.id} className="transition-colors hover:bg-surface-raised/40">
              <td className="table-cell mono font-medium">{rule.id}</td>
              <td className="table-cell whitespace-normal text-ink-muted">{rule.name}</td>
              <td className="table-cell">
                <DomainTag domain={rule.domain} />
              </td>
              <td className="table-cell">
                <SeverityBadge severity={rule.severity} />
              </td>
              <td className="table-cell mono text-[11px] text-ink-muted">{rule.type}</td>
              <td className="table-cell mono text-[11px] text-ink-muted">{rule.sources}</td>
              <td className="table-cell mono text-ink-faint">—</td>
              <td className="table-cell">
                <span
                  role="switch"
                  aria-checked="true"
                  aria-disabled="true"
                  aria-label={`${rule.id} 启用状态（Phase 3 接入）`}
                  title="Phase 3 接入 PATCH /api/v1/rules/{rule_id}"
                  className="relative inline-flex h-4 w-7 items-center rounded-full border border-baseline/40 bg-baseline/15"
                >
                  <span className="ml-auto mr-0.5 h-2.5 w-2.5 rounded-full bg-baseline" />
                </span>
              </td>
            </tr>
          ))}
        </TableShell>
      </Panel>

      <ContractPanel
        endpoints={[
          { method: 'GET', path: '/api/v1/rules', note: '全部检测规则、运行状态与触发次数' },
          {
            method: 'PATCH',
            path: '/api/v1/rules/{rule_id}',
            note: '在线启停，或微调 threshold / window_seconds / severity',
          },
          { method: 'GET', path: '/api/v1/system/capabilities', note: '已注册 Parser 列表与 LLM 联调状态（脱敏）' },
        ]}
        types={['Rule', 'RuleMatch', 'RuleUpdatePayload', 'SystemCapabilities', 'ParserCapability']}
      />
    </div>
  );
}
