import { useEffect, useLayoutEffect, useRef } from 'react';
import type { ReactNode } from 'react';
import * as echarts from 'echarts';
import type { ECElementEvent, ECharts, EChartsOption } from 'echarts';
import { ChartColumn } from 'lucide-react';
import { cx } from '../../lib/format';

export interface EChartBoxProps {
  /** 完整 option；每次引用变化都会以 notMerge=true 整体重设，避免残留旧系列 */
  option: EChartsOption | null;
  height?: number | string;
  className?: string;
  loading?: boolean;
  empty?: boolean;
  emptyTitle?: string;
  emptyHint?: ReactNode;
  onChartReady?: (chart: ECharts) => void;
  /** 容器尺寸变化回调，供响应式图表动态计算内衬与布局 */
  onContainerResize?: (size: { width: number; height: number }) => void;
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
  onContainerResize,
  onClick,
}: EChartBoxProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const chartRef = useRef<ECharts | null>(null);
  const appliedOptionRef = useRef<EChartsOption | null>(null);
  const optionRef = useRef<EChartsOption | null>(option);
  const onChartReadyRef = useRef(onChartReady);
  const onResizeRef = useRef(onContainerResize);
  const onClickRef = useRef(onClick);

  useEffect(() => {
    optionRef.current = option;
    onChartReadyRef.current = onChartReady;
    onResizeRef.current = onContainerResize;
    onClickRef.current = onClick;
  });

  // 首帧绘制前同步测量实际宽度，避免移动端先以默认桌面宽度渲染一帧
  useLayoutEffect(() => {
    const el = containerRef.current;
    if (!el || el.clientWidth <= 0 || el.clientHeight <= 0) return;
    onResizeRef.current?.({ width: el.clientWidth, height: el.clientHeight });
  }, []);

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;

    let chart: ECharts | null = null;

    const syncOption = () => {
      const next = optionRef.current;
      if (!chart || !next || appliedOptionRef.current === next) return;
      chart.setOption(next, { notMerge: true });
      appliedOptionRef.current = next;
    };

    const ensureChart = () => {
      if (chart || el.clientWidth === 0 || el.clientHeight === 0) return;
      const instance: ECharts = echarts.init(el, undefined, { renderer: 'canvas' });
      chart = instance;
      chartRef.current = instance;
      instance.on('click', (params: ECElementEvent) => {
        onClickRef.current?.(params, instance);
      });
      onResizeRef.current?.({ width: el.clientWidth, height: el.clientHeight });
      syncOption();
      onChartReadyRef.current?.(instance);
    };

    let resizeRafId: number | null = null;
    const observer = new ResizeObserver(() => {
      if (resizeRafId !== null) window.cancelAnimationFrame(resizeRafId);
      resizeRafId = window.requestAnimationFrame(() => {
        resizeRafId = null;
        if (el.clientWidth > 0 && el.clientHeight > 0) {
          onResizeRef.current?.({ width: el.clientWidth, height: el.clientHeight });
        }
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
    if (!option) {
      appliedOptionRef.current = null;
      return;
    }
    if (!chart || appliedOptionRef.current === option) return;
    chart.setOption(option, { notMerge: true });
    appliedOptionRef.current = option;
  }, [option]);

  const showEmpty = !loading && (empty ?? option == null);
  const style = typeof height === 'number' ? { height: `${height}px` } : { height };

  return (
    <div className={cx('relative w-full min-w-0 overflow-hidden', className)} style={style} aria-busy={loading}>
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
            className="h-4 w-4 animate-spin rounded-full border-2 dark:border border-line border-t-info"
            aria-hidden="true"
          />
          <span className="font-mono text-[11px] text-ink-faint">正在加载图表数据…</span>
        </div>
      ) : null}
      {showEmpty ? (
        <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center gap-2 px-6 text-center">
          <ChartColumn className="h-5 w-5 text-ink-faint" aria-hidden="true" />
          <p className="display-title text-[13px] text-ink-muted">{emptyTitle}</p>
          {emptyHint ? (
            <div className="max-w-md text-[11px] leading-relaxed text-ink-faint">{emptyHint}</div>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}
