import { useCallback, useEffect, useRef, useState } from 'react';
import type { HealthResponse } from '../types/api';

export type HealthStatus = 'checking' | 'online' | 'offline';

export interface HealthState {
  status: HealthStatus;
  database: string | null;
  checkedAt: number | null;
  rechecking: boolean;
  recheck: () => void;
}

const HEALTH_POLL_MS = 15_000;

/** 轮询 `GET /api/v1/health`：以请求序号防止定时探测与手动重测交错熄灭加载态。 */
export function useBackendHealth(): HealthState {
  const [status, setStatus] = useState<HealthStatus>('checking');
  const [database, setDatabase] = useState<string | null>(null);
  const [checkedAt, setCheckedAt] = useState<number | null>(null);
  const [recheckToken, setRecheckToken] = useState(0);
  const [rechecking, setRechecking] = useState(false);

  const probeSeqRef = useRef(0);
  const manualSeqRef = useRef(0);

  useEffect(() => {
    const controller = new AbortController();
    let timer: number | undefined;
    let cancelled = false;

    const probe = async (isManual: boolean) => {
      const seq = ++probeSeqRef.current;
      if (isManual) manualSeqRef.current = seq;
      try {
        const response = await fetch('/api/v1/health', {
          signal: controller.signal,
          headers: { Accept: 'application/json' },
          cache: 'no-store',
        });
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        const body = (await response.json()) as HealthResponse;
        if (cancelled || seq !== probeSeqRef.current) return;
        setStatus('online');
        setDatabase(body.database ?? null);
        setCheckedAt(Date.now());
      } catch {
        if (cancelled || seq !== probeSeqRef.current) return;
        setStatus('offline');
        setDatabase(null);
        setCheckedAt(Date.now());
      } finally {
        if (!cancelled) {
          if (seq >= manualSeqRef.current) setRechecking(false);
          timer = window.setTimeout(() => void probe(false), HEALTH_POLL_MS);
        }
      }
    };

    void probe(recheckToken > 0);

    return () => {
      cancelled = true;
      controller.abort();
      if (timer !== undefined) window.clearTimeout(timer);
    };
  }, [recheckToken]);

  const recheck = useCallback(() => {
    setRechecking(true);
    setRecheckToken((token) => token + 1);
  }, []);

  return { status, database, checkedAt, rechecking, recheck };
}
