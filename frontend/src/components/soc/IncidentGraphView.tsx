import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { ECElementEvent, ECharts, EChartsOption, ElementEvent } from 'echarts';
import { RotateCcw, X } from 'lucide-react';
import { cx, escapeHtml, truncateText } from '../../lib/format';
import {
  CHART_MONO,
  CHART_SANS,
  chartTooltipRow,
  getChartColors,
  getGraphCategoryVisuals,
  withAlpha,
} from '../../theme/chart';
import type { GraphCategoryVisual } from '../../theme/chart';
import { useTheme } from '../../context/ThemeContext';
import type { GraphNode, GraphNodeCategory, IncidentGraph, RiskDomain } from '../../types/api';
import { NODE_CATEGORY_LABELS, RISK_DOMAIN_LABELS } from './Badges';
import { EChartBox } from './EChartBox';
import { computeLayeredPositions } from './graphLayout';

const CATEGORY_ORDER: GraphNodeCategory[] = ['ip', 'user', 'process', 'file', 'device'];

const NODE_MIN_SIZE = 24;
const NODE_MAX_SIZE = 42;
const NODE_LABEL_MAX = 18;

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

function nodeSize(value: number, min: number, max: number): number {
  if (!(max > min)) return Math.round((NODE_MIN_SIZE + NODE_MAX_SIZE) / 2);
  const ratio = Math.min(1, Math.max(0, (value - min) / (max - min)));
  return Math.round(NODE_MIN_SIZE + ratio * (NODE_MAX_SIZE - NODE_MIN_SIZE));
}

function shortNodeLabel(name: string, category: GraphNodeCategory, maxChars: number): string {
  if (category === 'file' || category === 'device') {
    const parts = name.split('/').filter(Boolean);
    if (parts.length >= 2) {
      const base = parts[parts.length - 1];
      return truncateText(base, maxChars);
    }
  }
  return truncateText(name, Math.min(NODE_LABEL_MAX, maxChars));
}

function CategoryGlyph({ visual }: { visual: GraphCategoryVisual }) {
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

export interface IncidentGraphViewProps {
  graph: IncidentGraph | null;
  loading?: boolean;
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
  const { theme } = useTheme();
  const [chart, setChart] = useState<ECharts | null>(null);
  const [hiddenCategories, setHiddenCategories] = useState<Set<GraphNodeCategory>>(() => new Set());
  const [containerWidth, setContainerWidth] = useState(720);
  const [resetSeq, setResetSeq] = useState(0);

  const chartRef = useRef<ECharts | null>(null);
  const onSelectNodeRef = useRef(onSelectNode);

  useEffect(() => {
    onSelectNodeRef.current = onSelectNode;
  });

  // 切换事件时清空类别过滤
  useEffect(() => {
    setHiddenCategories(new Set());
  }, [graph?.incident_id]);

  const { allNodes, visibleNodes, visibleLinks, nodeById, categoryCounts } = useMemo(() => {
    const rawNodes = graph?.nodes ?? [];
    const counts = new Map<GraphNodeCategory, number>();
    const fullById = new Map<string, GraphNode>();
    for (const node of rawNodes) {
      fullById.set(node.id, node);
      counts.set(node.category, (counts.get(node.category) ?? 0) + 1);
    }
    const filteredNodes = rawNodes.filter((node) => !hiddenCategories.has(node.category));
    const visibleIds = new Set(filteredNodes.map((node) => node.id));
    const filteredLinks = (graph?.links ?? []).filter(
      (link) => visibleIds.has(link.source) && visibleIds.has(link.target),
    );
    return {
      allNodes: rawNodes,
      visibleNodes: filteredNodes,
      visibleLinks: filteredLinks,
      nodeById: fullById,
      categoryCounts: counts,
    };
  }, [graph, hiddenCategories]);

  const selectedNode = selectedNodeId ? (nodeById.get(selectedNodeId) ?? null) : null;

  const option = useMemo<EChartsOption | null>(() => {
    if (visibleNodes.length === 0) return null;

    const colors = getChartColors(theme);
    const visuals = getGraphCategoryVisuals(theme);
    const edgeStroke: Record<RiskDomain, string> = {
      security: colors.security,
      privacy: colors.privacy,
      neutral: colors.edgeNeutral,
    };

    const [minValue, maxValue] = valueExtent(visibleNodes);
    const positions = computeLayeredPositions(visibleNodes);

    // 按实际画布宽度响应式分配左右内衬与最大标签字数，避免 390px 被挤压及 1440px 右端裁剪
    const isNarrow = containerWidth < 500;
    const leftPad = isNarrow ? 34 : Math.max(54, Math.min(82, Math.round(containerWidth * 0.11)));
    const rightPad = isNarrow
      ? Math.max(82, Math.round(containerWidth * 0.25))
      : Math.max(132, Math.min(180, Math.round(containerWidth * 0.24)));
    const rightLabelMaxChars = Math.max(10, Math.floor((rightPad - 24) / 6.8));

    const pairTotals = new Map<string, number>();
    const pairSeen = new Map<string, number>();
    const fanoutCounts = new Map<string, number>();
    const fanoutSeen = new Map<string, number>();

    for (const link of visibleLinks) {
      const pk = `${link.source}->${link.target}`;
      pairTotals.set(pk, (pairTotals.get(pk) ?? 0) + 1);
      const fk = `${link.source}::${link.label}`;
      fanoutCounts.set(fk, (fanoutCounts.get(fk) ?? 0) + 1);
    }

    const formatTooltip = (params: unknown): string => {
      const info = params as { dataType?: string; dataIndex?: number; data?: { id?: string } };

      if (info.dataType === 'edge') {
        const link = typeof info.dataIndex === 'number' ? visibleLinks[info.dataIndex] : undefined;
        if (!link) return '';
        const source = nodeById.get(link.source)?.name ?? link.source;
        const target = nodeById.get(link.target)?.name ?? link.target;
        return (
          `<div style="min-width:200px">` +
          `<div style="font-size:12px;color:${colors.ink}">${escapeHtml(truncateText(source, 26))}` +
          `<span style="color:${colors.inkFaint}"> → </span>${escapeHtml(truncateText(target, 26))}</div>` +
          `<div style="margin-top:2px;font-size:11px;color:${colors.inkMuted}">${escapeHtml(
            link.label || '关联关系',
          )}</div>` +
          `<div style="margin-top:6px;padding-top:5px;border-top:1px solid ${colors.line}">` +
          chartTooltipRow(
            escapeHtml('关联告警'),
            escapeHtml(`${link.alert_ids.length} 条`),
            undefined,
            theme,
          ) +
          chartTooltipRow(escapeHtml('关联事件'), escapeHtml(`${link.value}`), undefined, theme) +
          `</div></div>`
        );
      }

      const node =
        nodeById.get(String(info.data?.id ?? '')) ??
        (typeof info.dataIndex === 'number' ? visibleNodes[info.dataIndex] : undefined);
      if (!node) return '';
      const catLabel = NODE_CATEGORY_LABELS[node.category] ?? node.category;
      return (
        `<div style="min-width:200px">` +
        `<div style="font-size:12px;font-weight:600;color:${colors.ink};overflow-wrap:anywhere;word-break:normal">${escapeHtml(
          node.name,
        )}</div>` +
        `<div style="margin-top:2px;font-size:11px;color:${colors.inkMuted}">${escapeHtml(catLabel)} · ${escapeHtml(
          RISK_DOMAIN_LABELS[node.risk_domain] ?? '未知风险域',
        )}</div>` +
        `<div style="margin-top:6px;padding-top:5px;border-top:1px solid ${colors.line}">` +
        chartTooltipRow(escapeHtml('关联事件'), escapeHtml(`${node.value}`), undefined, theme) +
        chartTooltipRow(
          escapeHtml('可联动证据'),
          escapeHtml(`${node.event_ids.length} 条`),
          undefined,
          theme,
        ) +
        `</div>` +
        `<div style="margin-top:6px;font-size:11px;color:${colors.inkFaint}">点击节点联动下方日志证据</div>` +
        `</div>`
      );
    };

    return {
      tooltip: {
        trigger: 'item',
        confine: true,
        backgroundColor: theme === 'light' ? colors.surface : colors.surfaceSunken,
        borderColor: theme === 'light' ? colors.lineStrong : colors.line,
        borderWidth: 1,
        padding: [8, 10],
        textStyle: { color: colors.ink, fontSize: 12, fontFamily: CHART_SANS },
        extraCssText:
          theme === 'light'
            ? 'border-radius:4px;box-shadow:none;'
            : `border-radius:6px;box-shadow:0 10px 28px ${withAlpha(colors.canvas, 0.72)};`,
        formatter: formatTooltip,
      },
      series: [
        {
          type: 'graph',
          layout: 'none',
          roam: true,
          draggable: true,
          cursor: 'pointer',
          left: leftPad,
          right: rightPad,
          top: 40,
          bottom: 54,
          scaleLimit: { min: 0.5, max: 3 },
          edgeSymbol: ['none', 'arrow'],
          edgeSymbolSize: [0, 8],
          // 静态分层坐标配合 hideOverlap 自动避让拥挤标签（如双向/多跳同位标签）
          labelLayout: { hideOverlap: true },
          label: {
            show: true,
            position: 'bottom',
            distance: 7,
            color: colors.inkLabel,
            fontFamily: CHART_MONO,
            fontSize: 11,
          },
          edgeLabel: {
            show: true,
            position: 'middle',
            distance: 4,
            color: colors.inkMuted,
            fontFamily: CHART_SANS,
            fontSize: 11,
            backgroundColor:
              theme === 'light' ? 'rgba(255, 255, 255, 0.96)' : withAlpha(colors.canvas, 0.9),
            borderColor:
              theme === 'light' ? withAlpha(colors.lineStrong, 0.4) : withAlpha(colors.line, 0.95),
            borderWidth: 1,
            borderRadius: 3,
            padding: [2, 5],
          },
          lineStyle: { width: 1.4, opacity: 0.68, curveness: 0.08 },
          animationDuration: 260,
          animationDurationUpdate: 220,
          emphasis: {
            focus: 'adjacency',
            scale: 1.08,
            itemStyle: { borderWidth: 2.5 },
            label: { color: colors.ink, fontWeight: 600 },
            edgeLabel: { show: true, color: colors.ink },
            lineStyle: { width: 2.2, opacity: 0.95 },
          },
          blur: {
            itemStyle: { opacity: 0.2 },
            label: { opacity: 0.4 },
            edgeLabel: { opacity: 0.2 },
            lineStyle: { opacity: 0.12 },
          },
          data: visibleNodes.map((node) => {
            const visual = visuals[node.category];
            const pos = positions.get(node.id) ?? { x: 280, y: 150, isRightmost: false };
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
                position: pos.isRightmost && !isNarrow ? 'right' : 'bottom',
                distance: pos.isRightmost && !isNarrow ? 10 : 7,
                formatter: () =>
                  shortNodeLabel(
                    node.name,
                    node.category,
                    pos.isRightmost && !isNarrow ? rightLabelMaxChars : NODE_LABEL_MAX,
                  ),
              },
            };
          }),
          links: visibleLinks.map((link) => {
            const pk = `${link.source}->${link.target}`;
            const pTotal = pairTotals.get(pk) ?? 1;
            const pIdx = pairSeen.get(pk) ?? 0;
            pairSeen.set(pk, pIdx + 1);

            const fk = `${link.source}::${link.label}`;
            const fTotal = fanoutCounts.get(fk) ?? 1;
            const fIdx = fanoutSeen.get(fk) ?? 0;
            fanoutSeen.set(fk, fIdx + 1);

            // 平行边加大曲率分离度，确保如 SSH 爆破 / SSH 登录 等边标签清晰不重叠
            const curveness =
              pTotal > 1 ? (pIdx === 0 ? -0.22 : 0.22 + (pIdx - 1) * 0.14) : fTotal >= 3 ? 0.06 : 0.04;
            const showEdgeLabel = !isNarrow && (fTotal <= 2 || fIdx === Math.floor(fTotal / 2));

            return {
              source: link.source,
              target: link.target,
              value: link.value,
              lineStyle: {
                color: edgeStroke[link.risk_domain] ?? edgeStroke.neutral,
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
  }, [visibleNodes, visibleLinks, nodeById, containerWidth, theme]);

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
      const moved = Math.hypot(event.offsetX - downX, event.offsetY - downY);
      if (!event.target && moved < 4) onSelectNodeRef.current?.(null);
    });
  }, []);

  useEffect(() => {
    if (!chart || visibleNodes.length === 0) return;
    chart.dispatchAction({ type: 'downplay', seriesIndex: 0 });
    if (!selectedNodeId) return;
    const index = visibleNodes.findIndex((node) => node.id === selectedNodeId);
    if (index < 0) return;
    chart.dispatchAction({ type: 'highlight', seriesIndex: 0, dataIndex: index });
  }, [chart, visibleNodes, selectedNodeId]);

  const handleClick = useCallback(
    (params: ECElementEvent) => {
      if (params.dataType !== 'node') return;
      const data = params.data as { id?: string } | undefined;
      const node = data?.id ? nodeById.get(data.id) : undefined;
      if (!node) return;
      onSelectNodeRef.current?.(selectedNodeId === node.id ? null : node);
    },
    [nodeById, selectedNodeId],
  );

  const handleResetView = useCallback(() => {
    setHiddenCategories(new Set());
    setResetSeq((seq) => seq + 1);
  }, []);

  const toggleCategory = useCallback((category: GraphNodeCategory) => {
    setHiddenCategories((prev) => {
      const next = new Set(prev);
      if (next.has(category)) next.delete(category);
      else next.add(category);
      return next;
    });
  }, []);

  const legendCategories = CATEGORY_ORDER.filter(
    (category) => (categoryCounts.get(category) ?? 0) > 0,
  );
  const visuals = getGraphCategoryVisuals(theme);

  return (
    <div className={cx('flex flex-col', className)}>
      <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 border-b border-line px-3 py-2">
        <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="图例筛选">
          {legendCategories.map((category) => {
            const hidden = hiddenCategories.has(category);
            return (
              <button
                key={category}
                type="button"
                aria-pressed={!hidden}
                onClick={() => toggleCategory(category)}
                title={hidden ? `显示「${NODE_CATEGORY_LABELS[category]}」` : `隐藏「${NODE_CATEGORY_LABELS[category]}」`}
                className={cx(
                  'inline-flex items-center gap-1.5 rounded border px-2 py-0.5 text-[11px] transition-colors',
                  hidden
                    ? 'border-line/60 bg-canvas/40 text-ink-faint line-through opacity-60'
                    : 'border-line bg-surface-raised/60 text-ink-muted hover:border-line-strong hover:text-ink',
                )}
              >
                <CategoryGlyph visual={visuals[category]} />
                <span>{NODE_CATEGORY_LABELS[category]}</span>
                <span className="mono text-ink-faint">{categoryCounts.get(category) ?? 0}</span>
              </button>
            );
          })}
        </div>
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            className="btn h-7 px-2 text-[11px]"
            onClick={handleResetView}
            title="重置视图与图例过滤"
          >
            <RotateCcw className="h-3 w-3" aria-hidden="true" />
            重置视图
          </button>
          <button
            type="button"
            className="btn h-7 px-2 text-[11px]"
            onClick={() => onSelectNodeRef.current?.(null)}
            disabled={!selectedNode}
            title="取消节点选中，恢复全图"
          >
            <X className="h-3 w-3" aria-hidden="true" />
            清除选中
          </button>
        </div>
      </div>

      <EChartBox
        key={resetSeq}
        option={option}
        height={height}
        loading={loading}
        empty={visibleNodes.length === 0}
        emptyTitle={allNodes.length === 0 ? '暂无主体-资源关系图谱' : '当前图例筛选已隐藏全部节点'}
        emptyHint={
          allNodes.length === 0
            ? '该事件关联的告警不足，无法构建主体与资源之间的关系。'
            : '点击上方图例或「重置视图」恢复节点展示。'
        }
        onChartReady={handleChartReady}
        onContainerResize={({ width }) => setContainerWidth(width)}
        onClick={handleClick}
      />

      <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 border-t border-line px-3 py-1.5 text-[11px] text-ink-faint">
        {selectedNode ? (
          <span className="min-w-0 truncate">
            已选中 <span className="mono text-ink">{selectedNode.name}</span>
            <span className="mx-1.5">·</span>
            {NODE_CATEGORY_LABELS[selectedNode.category]}
            <span className="mx-1.5">·</span>
            可联动证据 <span className="mono text-ink">{selectedNode.event_ids.length}</span> 条
          </span>
        ) : (
          <span>点击节点联动证据 · 点击图例显隐类别 · 滚轮缩放</span>
        )}
        <span className="mono">
          节点 {visibleNodes.length} · 关系 {visibleLinks.length}
        </span>
      </div>
    </div>
  );
}
