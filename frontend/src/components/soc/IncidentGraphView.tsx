import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { ECElementEvent, ECharts, EChartsOption, ElementEvent } from 'echarts';
import { RotateCcw, X } from 'lucide-react';
import type { GraphNode, GraphNodeCategory, IncidentGraph, RiskDomain } from '../../types/api';
import { EChartBox } from './EChartBox';

/* ------------------------------------------------------------------ */
/* 主体-资源关系图谱                                                     */
/* ------------------------------------------------------------------ */

/*
 * 视觉与交互约定：
 * - 五类节点用「形状 + 语义色描边」双重区分，填充统一为语义色 16% 透明度，
 *   避免实心色块在深色画布上喧宾夺主；节点尺寸按关联事件数线性映射到 24–44px。
 * - 选中态通过 ECharts 的 highlight / downplay 动作下发（adjacency 焦点 + blur 降透明度），
 *   这是一次 light update：既不会让力导向重新布局，也不会复位用户的平移缩放。
 *   若把选中态写进 option 再 setOption(notMerge)，每次点击都会整图重排。
 * - 画布内的 ECharts legend 会用分类样式覆盖节点级 itemStyle（categoryVisual 的
 *   extend 顺序），因此图例改用上方 HTML 工具条绘制，option 中不再传 categories。
 * - 刻意不启用 labelLayout.hideOverlap：标签避让只在首帧（circular 初始布局）跑一次，
 *   力导向迭代不会重新计算，被隐藏的边标签不会再出现，会直接丢掉关系语义。
 */

type ClassValue = string | false | null | undefined;

function cx(...parts: ClassValue[]): string {
  return parts.filter((part): part is string => typeof part === 'string' && part.length > 0).join(' ');
}

interface CategoryVisual {
  label: string;
  symbol: 'diamond' | 'circle' | 'roundRect' | 'rect' | 'pin';
  /** 描边色，与 tailwind.config.ts 语义令牌取值一致 */
  stroke: string;
  /** 填充色：语义色低透明度 */
  fill: string;
}

const CATEGORY_ORDER: GraphNodeCategory[] = ['ip', 'user', 'process', 'file', 'device'];

const CATEGORY_VISUALS: Record<GraphNodeCategory, CategoryVisual> = {
  ip: {
    label: '攻击源 IP',
    symbol: 'diamond',
    stroke: '#F43F5E',
    fill: 'rgba(244, 63, 94, 0.16)',
  },
  user: {
    label: '系统账号',
    symbol: 'circle',
    stroke: '#38BDF8',
    fill: 'rgba(56, 189, 248, 0.16)',
  },
  process: {
    label: '执行进程',
    symbol: 'roundRect',
    stroke: '#F97316',
    fill: 'rgba(249, 115, 22, 0.16)',
  },
  file: {
    label: '敏感文件',
    symbol: 'rect',
    stroke: '#A855F7',
    fill: 'rgba(168, 85, 247, 0.16)',
  },
  device: {
    label: '隐私设备',
    symbol: 'pin',
    stroke: '#EC4899',
    fill: 'rgba(236, 72, 153, 0.16)',
  },
};

/** 边按风险域着色：安全威胁红、隐私侵犯紫、基线关系用中性灰蓝。 */
const DOMAIN_STROKE: Record<RiskDomain, string> = {
  security: '#F43F5E',
  privacy: '#A855F7',
  neutral: '#7C8799',
};

/** tooltip 中展示的风险域文案，与 Badges 的语义色保持一致 */
const RISK_DOMAIN_TEXT: Record<RiskDomain, string> = {
  security: '安全威胁',
  privacy: '隐私侵犯',
  neutral: '正常基线',
};

const MONO_FAMILY =
  '"JetBrains Mono", "IBM Plex Mono", "SFMono-Regular", Menlo, Consolas, "Liberation Mono", monospace';
const SANS_FAMILY =
  'Inter, "HarmonyOS Sans SC", "PingFang SC", "Microsoft YaHei", "Noto Sans CJK SC", system-ui, sans-serif';
/** tooltip 内联样式用的等宽字体栈（不含双引号，避免撑破 style 属性） */
const TOOLTIP_MONO = 'ui-monospace, Menlo, Consolas, monospace';

const NODE_MIN_SIZE = 24;
const NODE_MAX_SIZE = 44;
const NODE_LABEL_MAX = 18;

/* ------------------------------------------------------------------ */
/* 工具函数                                                             */
/* ------------------------------------------------------------------ */

function visualOf(category: GraphNodeCategory): CategoryVisual {
  return CATEGORY_VISUALS[category] ?? CATEGORY_VISUALS.user;
}

function truncate(text: string, max: number): string {
  return text.length > max ? `${text.slice(0, max - 1)}…` : text;
}

const HTML_ESCAPES: Record<string, string> = {
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&#39;',
};

/** tooltip 走 HTML 字符串，节点名 / 路径 / 关系语义全部转义后再拼装 */
function escapeHtml(text: string): string {
  return text.replace(/[&<>"']/g, (char) => HTML_ESCAPES[char] ?? char);
}

function tipRow(label: string, value: string): string {
  return (
    `<div style="display:flex;justify-content:space-between;gap:18px;margin-top:3px;font-size:11px;color:#9CA3AF">` +
    `<span>${escapeHtml(label)}</span>` +
    `<span style="font-family:${TOOLTIP_MONO};color:#F3F4F6">${escapeHtml(value)}</span>` +
    `</div>`
  );
}

function valueExtent(nodes: GraphNode[]): [number, number] {
  let min = Number.POSITIVE_INFINITY;
  let max = Number.NEGATIVE_INFINITY;
  for (const node of nodes) {
    const value = Number.isFinite(node.value) ? node.value : 0;
    if (value < min) min = value;
    if (value > max) max = value;
  }
  return Number.isFinite(min) ? [min, max] : [0, 0];
}

/** 关联事件数 → 节点直径（24–44px） */
function nodeSize(value: number, min: number, max: number): number {
  if (!(max > min)) return Math.round((NODE_MIN_SIZE + NODE_MAX_SIZE) / 2);
  const ratio = Math.min(1, Math.max(0, (value - min) / (max - min)));
  return Math.round(NODE_MIN_SIZE + ratio * (NODE_MAX_SIZE - NODE_MIN_SIZE));
}

/** 按攻击链语义将节点分为左→右 4 列：攻击源 IP → 系统账号 → 执行进程 → 敏感文件 / 隐私设备 */
const KILL_CHAIN_COLUMNS: readonly (readonly GraphNodeCategory[])[] = [
  ['ip'],
  ['user'],
  ['process'],
  ['file', 'device'],
];

interface LayeredPosition {
  x: number;
  y: number;
  isRightmost: boolean;
}

function computeLayeredPositions(nodes: GraphNode[]): Map<string, LayeredPosition> {
  const buckets: GraphNode[][] = [];
  for (const cats of KILL_CHAIN_COLUMNS) {
    const group = nodes
      .filter((n) => cats.includes(n.category))
      .sort((a, b) => b.value - a.value || a.name.localeCompare(b.name));
    if (group.length > 0) buckets.push(group);
  }
  const placedIds = new Set(buckets.flat().map((n) => n.id));
  const leftovers = nodes.filter((n) => !placedIds.has(n.id));
  if (leftovers.length > 0) buckets.push(leftovers);

  const positions = new Map<string, LayeredPosition>();
  const colCount = buckets.length;
  // 固定全局坐标包围盒为 540×300（与画布绘图区 ~574×316 保持 1.8:1 等比），
  // 避免 ECharts layout:'none' 独立缩放 X/Y 轴引发图元非等比拉伸
  const xSpan = 540;
  const ySpan = 300;
  const yCenter = ySpan / 2;

  buckets.forEach((group, colIdx) => {
    const x = colCount === 1 ? xSpan / 2 : (colIdx / (colCount - 1)) * xSpan;
    const isRightmost = colIdx === colCount - 1 && colCount > 1;
    const count = group.length;

    group.forEach((node, rowIdx) => {
      let y: number;
      if (count === 1) {
        y = yCenter;
      } else if (count === 2 && buckets.every((b) => b.length <= 2)) {
        // 全图最高列仅 2 个节点时也撑满 [0, 300]，保证等比不拉伸
        y = rowIdx === 0 ? 0 : ySpan;
      } else if (count === 2) {
        y = rowIdx === 0 ? ySpan * 0.25 : ySpan * 0.75;
      } else {
        y = (rowIdx / (count - 1)) * ySpan;
      }
      positions.set(node.id, { x: Math.round(x), y: Math.round(y), isRightmost });
    });
  });

  return positions;
}

function shortNodeLabel(name: string, category: GraphNodeCategory): string {
  if (category === 'file' || category === 'device') {
    const parts = name.split('/').filter(Boolean);
    if (parts.length >= 2) {
      const base = parts[parts.length - 1];
      return truncate(`…/${base}`, 24);
    }
  }
  return truncate(name, NODE_LABEL_MAX);
}

/* ------------------------------------------------------------------ */
/* 图例字形：与 ECharts 节点形状保持一致                                  */
/* ------------------------------------------------------------------ */

function CategoryGlyph({ category }: { category: GraphNodeCategory }) {
  const visual = visualOf(category);
  const paint = { stroke: visual.stroke, strokeWidth: 1.2, fill: visual.fill };
  return (
    <svg className="h-2.5 w-2.5 flex-none" viewBox="0 0 10 10" aria-hidden="true">
      {visual.symbol === 'diamond' ? <path d="M5 0.8 9.2 5 5 9.2 0.8 5Z" {...paint} /> : null}
      {visual.symbol === 'circle' ? <circle cx="5" cy="5" r="3.9" {...paint} /> : null}
      {visual.symbol === 'roundRect' ? (
        <rect x="1.1" y="1.1" width="7.8" height="7.8" rx="2" {...paint} />
      ) : null}
      {visual.symbol === 'rect' ? <rect x="1.4" y="1.4" width="7.2" height="7.2" {...paint} /> : null}
      {visual.symbol === 'pin' ? (
        <path d="M5 9.4C5 9.4 1.2 6.1 1.2 3.7A3.8 3.8 0 0 1 8.8 3.7C8.8 6.1 5 9.4 5 9.4Z" {...paint} />
      ) : null}
    </svg>
  );
}

/* ------------------------------------------------------------------ */
/* 组件                                                                 */
/* ------------------------------------------------------------------ */

export interface IncidentGraphViewProps {
  graph: IncidentGraph | null;
  loading?: boolean;
  /** 当前选中节点 ID：由父组件持有，用于与下方日志证据联动 */
  selectedNodeId?: string | null;
  onSelectNode?: (node: GraphNode | null) => void;
  className?: string;
  height?: number | string;
}

export function IncidentGraphView({
  graph,
  loading = false,
  selectedNodeId = null,
  onSelectNode,
  className,
  height = 420,
}: IncidentGraphViewProps) {
  // chart state 触发选中态副作用；chartRef 供按钮回调直接下发动作而不引发重渲染
  const [chart, setChart] = useState<ECharts | null>(null);
  const chartRef = useRef<ECharts | null>(null);
  const onSelectNodeRef = useRef(onSelectNode);

  useEffect(() => {
    onSelectNodeRef.current = onSelectNode;
  });

  const { nodes, links, nodeById, categoryCounts } = useMemo(() => {
    const rawNodes = graph?.nodes ?? [];
    const ids = new Set(rawNodes.map((node) => node.id));
    // 丢弃指向不存在节点的边，避免 ECharts 关系图出现悬空端点
    const rawLinks = (graph?.links ?? []).filter(
      (link) => ids.has(link.source) && ids.has(link.target),
    );
    const byId = new Map<string, GraphNode>();
    const counts = new Map<GraphNodeCategory, number>();
    for (const node of rawNodes) {
      byId.set(node.id, node);
      counts.set(node.category, (counts.get(node.category) ?? 0) + 1);
    }
    return { nodes: rawNodes, links: rawLinks, nodeById: byId, categoryCounts: counts };
  }, [graph]);

  const selectedNode = selectedNodeId ? (nodeById.get(selectedNodeId) ?? null) : null;

  /* option 只依赖图数据：选中态不进入 option，避免点击节点触发整图重排 */
  const option = useMemo<EChartsOption | null>(() => {
    if (nodes.length === 0) return null;

    const [minValue, maxValue] = valueExtent(nodes);
    const positions = computeLayeredPositions(nodes);

    // 同一对节点间有多条平行边时分配不同曲率，避免标签与箭头重叠
    const pairTotals = new Map<string, number>();
    const pairSeen = new Map<string, number>();
    // 同源节点向多个同类目标发出相同语义边（如 python3 -> 6 个文件 均标「越权读取」）时，
    // 仅在中位边显示边标签，避免 6 个相同标签堆叠；悬停/选中仍完整呈现
    const fanoutCounts = new Map<string, number>();
    const fanoutSeen = new Map<string, number>();
    for (const link of links) {
      const pk = `${link.source}->${link.target}`;
      pairTotals.set(pk, (pairTotals.get(pk) ?? 0) + 1);
      const fk = `${link.source}::${link.label}`;
      fanoutCounts.set(fk, (fanoutCounts.get(fk) ?? 0) + 1);
    }

    const formatTooltip = (params: unknown): string => {
      const info = params as {
        dataType?: string;
        dataIndex?: number;
        data?: { id?: string };
      };

      if (info.dataType === 'edge') {
        const link = typeof info.dataIndex === 'number' ? links[info.dataIndex] : undefined;
        if (!link) return '';
        const source = nodeById.get(link.source)?.name ?? link.source;
        const target = nodeById.get(link.target)?.name ?? link.target;
        return (
          `<div style="min-width:200px">` +
          `<div style="font-size:12px;color:#F3F4F6">${escapeHtml(truncate(source, 26))}` +
          `<span style="color:#7C8799"> → </span>${escapeHtml(truncate(target, 26))}</div>` +
          `<div style="margin-top:2px;font-size:11px;color:#9CA3AF">${escapeHtml(link.label || '关联关系')}</div>` +
          `<div style="margin-top:6px;padding-top:5px;border-top:1px solid #1F2937">` +
          tipRow('关联告警', `${link.alert_ids.length} 条`) +
          tipRow('关联事件', `${link.value}`) +
          `</div></div>`
        );
      }

      const node =
        nodeById.get(String(info.data?.id ?? '')) ??
        (typeof info.dataIndex === 'number' ? nodes[info.dataIndex] : undefined);
      if (!node) return '';
      const visual = visualOf(node.category);
      return (
        `<div style="min-width:200px">` +
        `<div style="font-size:12px;font-weight:600;color:#F3F4F6;word-break:break-all">${escapeHtml(node.name)}</div>` +
        `<div style="margin-top:2px;font-size:11px;color:#9CA3AF">${escapeHtml(visual.label)} · ${escapeHtml(
          RISK_DOMAIN_TEXT[node.risk_domain] ?? '未知风险域',
        )}</div>` +
        `<div style="margin-top:6px;padding-top:5px;border-top:1px solid #1F2937">` +
        tipRow('关联事件', `${node.value}`) +
        tipRow('可联动证据', `${node.event_ids.length} 条`) +
        `</div>` +
        `<div style="margin-top:6px;font-size:10px;color:#7C8799">点击节点联动下方日志证据</div>` +
        `</div>`
      );
    };

    return {
      tooltip: {
        trigger: 'item',
        confine: true,
        backgroundColor: '#0C121F',
        borderColor: '#1F2937',
        borderWidth: 1,
        padding: [8, 10],
        textStyle: { color: '#F3F4F6', fontSize: 12, fontFamily: SANS_FAMILY },
        extraCssText: 'border-radius:6px;box-shadow:0 10px 28px rgba(0,0,0,0.5);',
        formatter: formatTooltip,
      },
      series: [
        {
          type: 'graph',
          layout: 'none',
          roam: true,
          draggable: true,
          cursor: 'pointer',
          left: 76,
          right: 176,
          top: 46,
          bottom: 52,
          scaleLimit: { min: 0.5, max: 3 },
          edgeSymbol: ['none', 'arrow'],
          edgeSymbolSize: [0, 8],
          label: {
            show: true,
            position: 'bottom',
            distance: 7,
            color: '#E5E7EB',
            fontFamily: MONO_FAMILY,
            fontSize: 11,
          },
          edgeLabel: {
            show: true,
            position: 'middle',
            distance: 4,
            color: '#9CA3AF',
            fontFamily: SANS_FAMILY,
            fontSize: 10,
            backgroundColor: 'rgba(9, 13, 22, 0.88)',
            borderColor: 'rgba(31, 41, 55, 0.95)',
            borderWidth: 1,
            borderRadius: 3,
            padding: [2, 5],
          },
          lineStyle: { width: 1.4, opacity: 0.65, curveness: 0.06 },
          animationDuration: 300,
          animationDurationUpdate: 250,
          emphasis: {
            focus: 'adjacency',
            scale: 1.08,
            itemStyle: { borderWidth: 2.5 },
            label: { color: '#F3F4F6', fontWeight: 600 },
            edgeLabel: { show: true, color: '#F3F4F6' },
            lineStyle: { width: 2.2, opacity: 0.95 },
          },
          blur: {
            itemStyle: { opacity: 0.2 },
            label: { opacity: 0.4 },
            edgeLabel: { opacity: 0.2 },
            lineStyle: { opacity: 0.12 },
          },
          data: nodes.map((node) => {
            const visual = visualOf(node.category);
            const pos = positions.get(node.id) ?? { x: 300, y: 190, isRightmost: false };
            return {
              id: node.id,
              name: node.name,
              value: node.value,
              x: pos.x,
              y: pos.y,
              symbol: visual.symbol,
              symbolSize: nodeSize(node.value, minValue, maxValue),
              cursor: 'pointer',
              itemStyle: {
                color: visual.fill,
                borderColor: visual.stroke,
                borderWidth: 1.5,
              },
              label: {
                position: pos.isRightmost ? 'right' : 'bottom',
                distance: pos.isRightmost ? 10 : 7,
                formatter: () => shortNodeLabel(node.name, node.category),
              },
            };
          }),
          links: links.map((link) => {
            const pk = `${link.source}->${link.target}`;
            const pTotal = pairTotals.get(pk) ?? 1;
            const pIdx = pairSeen.get(pk) ?? 0;
            pairSeen.set(pk, pIdx + 1);

            const fk = `${link.source}::${link.label}`;
            const fTotal = fanoutCounts.get(fk) ?? 1;
            const fIdx = fanoutSeen.get(fk) ?? 0;
            fanoutSeen.set(fk, fIdx + 1);

            const curveness =
              pTotal > 1 ? (pIdx - (pTotal - 1) / 2) * 0.24 : fTotal >= 3 ? 0.06 : 0.04;
            const showEdgeLabel = fTotal <= 2 || fIdx === Math.floor(fTotal / 2);

            return {
              source: link.source,
              target: link.target,
              value: link.value,
              lineStyle: {
                color: DOMAIN_STROKE[link.risk_domain] ?? DOMAIN_STROKE.neutral,
                curveness,
              },
              label: {
                show: showEdgeLabel,
                formatter: () => link.label,
              },
            };
          }),
        },
      ],
    };
  }, [nodes, links, nodeById]);

  /** 实例就绪：挂载 zrender 级事件，用于识别「点击空白处」取消选中 */
  const handleChartReady = useCallback((instance: ECharts) => {
    chartRef.current = instance;
    setChart(instance);

    const zr = instance.getZr();
    let downX = 0;
    let downY = 0;
    let pressed = false;

    zr.on('mousedown', (event: ElementEvent) => {
      downX = event.offsetX;
      downY = event.offsetY;
      pressed = true;
    });

    zr.on('click', (event: ElementEvent) => {
      if (!pressed) return;
      pressed = false;
      // 拖拽平移结束时 zrender 仍会派发 click，用位移阈值区分「点击空白」与「拖拽」
      const moved = Math.hypot(event.offsetX - downX, event.offsetY - downY);
      if (!event.target && moved < 4) onSelectNodeRef.current?.(null);
    });
  }, []);

  /* 选中态下发：highlight 走 adjacency 焦点，非相邻节点与边自动进入 blur 态 */
  useEffect(() => {
    if (!chart || nodes.length === 0) return;
    chart.dispatchAction({ type: 'downplay', seriesIndex: 0 });
    if (!selectedNodeId) return;
    const index = nodes.findIndex((node) => node.id === selectedNodeId);
    if (index < 0) return;
    chart.dispatchAction({ type: 'highlight', seriesIndex: 0, dataIndex: index });
  }, [chart, nodes, selectedNodeId]);

  const handleClick = useCallback(
    (params: ECElementEvent) => {
      if (params.dataType !== 'node') return;
      const data = params.data as { id?: string } | undefined;
      const node = data?.id ? nodeById.get(data.id) : undefined;
      if (!node) return;
      // 再次点击已选中节点视为取消选中
      onSelectNodeRef.current?.(selectedNodeId === node.id ? null : node);
    },
    [nodeById, selectedNodeId],
  );

  const handleResetView = useCallback(() => {
    // 全量 echarts 入口已注册 toolbox 的 restore 动作：重置 roam 平移缩放并重新布局
    chartRef.current?.dispatchAction({ type: 'restore' });
  }, []);

  const handleClearSelection = useCallback(() => {
    onSelectNodeRef.current?.(null);
  }, []);

  const legendCategories = CATEGORY_ORDER.filter(
    (category) => (categoryCounts.get(category) ?? 0) > 0,
  );

  return (
    <div className={cx('flex flex-col', className)}>
      <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 border-b border-line px-3 py-2">
        <ul className="flex flex-wrap items-center gap-x-3.5 gap-y-1">
          {legendCategories.map((category) => (
            <li key={category} className="flex items-center gap-1.5 text-[11px] text-ink-muted">
              <CategoryGlyph category={category} />
              <span>{visualOf(category).label}</span>
              <span className="mono text-ink-faint">{categoryCounts.get(category) ?? 0}</span>
            </li>
          ))}
          <li className="flex items-center gap-1.5 text-[11px] text-ink-faint">
            <svg className="h-2.5 w-4 flex-none" viewBox="0 0 16 10" aria-hidden="true">
              <path d="M1 5H13" stroke="currentColor" strokeWidth="1" />
              <path d="M10.5 2.2 14 5l-3.5 2.8" fill="none" stroke="currentColor" strokeWidth="1" />
            </svg>
            行为方向
          </li>
        </ul>
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            className="btn h-7 px-2 text-[11px]"
            onClick={handleResetView}
            title="重置平移缩放并重新布局"
          >
            <RotateCcw className="h-3 w-3" aria-hidden="true" />
            重置视图
          </button>
          <button
            type="button"
            className="btn h-7 px-2 text-[11px]"
            onClick={handleClearSelection}
            disabled={!selectedNode}
            title="取消节点选中，恢复全图"
          >
            <X className="h-3 w-3" aria-hidden="true" />
            清除选中
          </button>
        </div>
      </div>

      <EChartBox
        option={option}
        height={height}
        loading={loading}
        empty={nodes.length === 0}
        emptyTitle="暂无主体-资源关系图谱"
        emptyHint="该事件关联的告警不足，无法构建主体与资源之间的关系，请先完成日志接入与检测。"
        onChartReady={handleChartReady}
        onClick={handleClick}
      />

      <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 border-t border-line px-3 py-1.5 text-[11px] text-ink-faint">
        {selectedNode ? (
          <span className="min-w-0 truncate">
            已选中 <span className="mono text-ink">{selectedNode.name}</span>
            <span className="mx-1.5">·</span>
            {visualOf(selectedNode.category).label}
            <span className="mx-1.5">·</span>
            可联动证据 <span className="mono text-ink">{selectedNode.event_ids.length}</span> 条
          </span>
        ) : (
          <span>点击节点联动下方日志证据 · 拖拽平移 · 滚轮缩放</span>
        )}
        <span className="mono">
          节点 {nodes.length} · 关系 {links.length}
        </span>
      </div>
    </div>
  );
}
