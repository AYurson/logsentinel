import { useCallback, useEffect, useRef, useState } from 'react';

/**
 * Leading + trailing 双沿节流刷新：
 * 当 SSE `dataVersion` 在短时间内突发更新时，按 `intervalMs` 节流触发 `refreshTick`，
 * 且保证窗口内若落有新版本变更，窗末必补触发一次尾缘拉取。
 */
export function useThrottledRefresh(dataVersion: number, intervalMs: number) {
  const [refreshTick, setRefreshTick] = useState(0);
  const lastFetchAtRef = useRef(0);
  const throttleTimerRef = useRef<number | null>(null);
  const pendingTrailingRef = useRef(false);

  const markFetched = useCallback(() => {
    lastFetchAtRef.current = Date.now();
  }, []);

  useEffect(() => {
    if (dataVersion === 0) return;
    if (throttleTimerRef.current !== null) {
      pendingTrailingRef.current = true;
      return;
    }

    const scheduleNext = () => {
      const delay = Math.max(0, intervalMs - (Date.now() - lastFetchAtRef.current));
      throttleTimerRef.current = window.setTimeout(() => {
        throttleTimerRef.current = null;
        setRefreshTick((tick) => tick + 1);
        if (pendingTrailingRef.current) {
          pendingTrailingRef.current = false;
          scheduleNext();
        }
      }, delay);
    };

    scheduleNext();
  }, [dataVersion, intervalMs]);

  useEffect(
    () => () => {
      if (throttleTimerRef.current !== null) {
        window.clearTimeout(throttleTimerRef.current);
        throttleTimerRef.current = null;
      }
    },
    [],
  );

  return { refreshTick, markFetched };
}
