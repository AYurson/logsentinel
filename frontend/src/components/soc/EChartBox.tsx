import { useEffect, useRef } from 'react';
import type { ReactNode } from 'react';
import * as echarts from 'echarts';
import type { ECElementEvent, ECharts, EChartsOption } from 'echarts';
import { ChartColumn } from 'lucide-react';

/* ------------------------------------------------------------------ */
/* ECharts 实例生命周期封装                                              */
/* ------------------------------------------------------------------ */

/*
 * 刻意使用 `import * as echarts from 'echarts'` 全量入口：
 * 本组件是全站唯一图表容器，Wave 2 的趋势线 / 柱状 / 饼图 / 关系图谱都经由它渲染，
 * 全量入口保证任意 series 与组件（含 toolbox 的 `restore` 动作）均已注册，
 * 避免按需注册遗漏导致的运行期「Component not exists」。
 */

type ClassValue = string | false | null | undefined;

function cx(...parts: ClassValue[]): string {
  return parts.filter((part): part is string => typeof part === 'string' && part.length > 0).join(' ');
}

export interface EChartBoxProps {
  /** 完整 option；每次引用变化都会以 notMerge=true 整体重设，避免残留旧系列 */
  option: EChartsOption | null;
  /** 容器高度，数字按 px 处理 */
  height?: number | string;
  className?: string;
  /** 加载中：画布降透明度并叠加克制的加载占位 */
  loading?: boolean;
  /** 显式空态；缺省时 `option` 为 null 即视为空态 */
  empty?: boolean;
  emptyTitle?: string;
  /** 空态补充引导，例如跳转 `/ingest` 的操作入口 */
  emptyHint?: ReactNode;
  /** 实例就绪回调：供图谱等组件挂载 zrender 级事件（点击空白等） */
  onChartReady?: (chart: ECharts) => void;
  /** 元素点击回调：图谱节点 / 边联动、图表下钻 */
  onClick?: (params: ECElementEvent, chart: ECharts) => void;
}

export function EChartBox({
  option,
  height = 280,
  className,
  loading = false,
  empty,
  emptyTitle = '暂无图表数据',
  emptyHint,
  onChartReady,
  onClick,
}: EChartBoxProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const chartRef = useRef<ECharts | null>(null);
  /** 已下发给实例的 option 引用，避免同一份 option 被重复 setOption */
  const appliedOptionRef = useRef<EChartsOption | null>(null);
  const optionRef = useRef<EChartsOption | null>(option);
  const onChartReadyRef = useRef(onChartReady);
  const onClickRef = useRef(onClick);

  // 回调与 option 走 ref，保证实例只创建一次、不会因父组件重渲染而重建
  useEffect(() => {
    optionRef.current = option;
    onChartReadyRef.current = onChartReady;
    onClickRef.current = onClick;
  });

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;

    let chart: ECharts | null = null;

    const applyOption = (next: EChartsOption | null) => {
      if (!chart || !next || appliedOptionRef.current === next) return;
      chart.setOption(next, { notMerge: true });
      appliedOptionRef.current = next;
    };

    const ensureChart = () => {
      // 容器尺寸为 0（隐藏面板 / 首帧未布局）时推迟初始化，避免 ECharts 尺寸告警
      if (chart || el.clientWidth === 0 || el.clientHeight === 0) return;
      const instance: ECharts = echarts.init(el, undefined, { renderer: 'canvas' });
      chart = instance;
      chartRef.current = instance;
      instance.on('click', (params: ECElementEvent) => {
        onClickRef.current?.(params, instance);
      });
      applyOption(optionRef.current);
      // option 就绪后再通知外部，便于调用方立即 dispatchAction
      onChartReadyRef.current?.(instance);
    };

    let resizeRafId: number | null = null;
    const observer = new ResizeObserver(() => {
      if (resizeRafId !== null) window.cancelAnimationFrame(resizeRafId);
      resizeRafId = window.requestAnimationFrame(() => {
        resizeRafId = null;
        if (chart) chart.resize();
        else ensureChart();
      });
    });
    observer.observe(el);
    ensureChart();

    return () => {
      if (resizeRafId !== null) window.cancelAnimationFrame(resizeRafId);
      observer.disconnect();
      chart?.dispose();
      chart = null;
      chartRef.current = null;
      appliedOptionRef.current = null;
    };
  }, []);

  useEffect(() => {
    const chart = chartRef.current;
    if (!chart || !option || appliedOptionRef.current === option) return;
    chart.setOption(option, { notMerge: true });
    appliedOptionRef.current = option;
  }, [option]);

  const showEmpty = !loading && (empty ?? option == null);
  const style = typeof height === 'number' ? { height: `${height}px` } : { height };

  return (
    <div className={cx('relative w-full', className)} style={style} aria-busy={loading}>
      <div
        ref={containerRef}
        className={cx(
          'h-full w-full transition-opacity duration-200',
          loading && 'opacity-40',
          showEmpty && 'pointer-events-none opacity-0',
        )}
      />
      {loading ? (
        <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center gap-2.5">
          <span
            className="h-4 w-4 animate-spin rounded-full border-2 border-line border-t-info"
            aria-hidden="true"
          />
          <span className="font-mono text-[11px] text-ink-faint">正在加载图表数据…</span>
        </div>
      ) : null}
      {showEmpty ? (
        <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center gap-2 px-6 text-center">
          <ChartColumn className="h-5 w-5 text-ink-faint" aria-hidden="true" />
          <p className="text-[13px] text-ink-muted">{emptyTitle}</p>
          {emptyHint ? (
            <div className="max-w-md text-[11px] leading-relaxed text-ink-faint">{emptyHint}</div>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}
