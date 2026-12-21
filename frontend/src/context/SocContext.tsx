/**
 * LogSentinel 全局 SOC 状态（docs/plan-phase4.md 第 2 节共享契约）
 *
 * 承载跨页面共享的四类状态：
 * 1. 批次选择（`selectedBatchId`，null = 全部批次）；
 * 2. 平台能力与 SSE 连接状态；
 * 3. 实时回放会话与进度；
 * 4. SSE 实时告警流 + `dataVersion`（各页面据此平滑重取数据）。
 *
 * 约定：不缓存任何业务列表（告警 / 事件 / 日志仍由各页面按 `dataVersion` 自行请求），
 * 这里只做「连接 + 通知」，避免多份数据源互相覆盖。
 */

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
} from 'react';
import type { Dispatch, ReactNode, SetStateAction } from 'react';
import { clearAllBatches, getCapabilities, listBatches, startReplay, subscribeSSE } from '../api/client';
import type {
  Alert,
  BatchSummary,
  ReplayProgress,
  ReplaySession,
  ReplaySpeed,
  SSEEvent,
  SystemCapabilities,
} from '../types/api';

/** SSE 连接三态：连接中 / 实时 / 不可用（不可用时后台按退避重试）。 */
export type StreamStatus = 'connecting' | 'live' | 'unavailable';

/** 实时告警流最多保留的最新条数。 */
const LIVE_ALERT_LIMIT = 40;

/** SSE 断线后的重连退避（毫秒）：4s → 8s → 16s → 30s 封顶。 */
const STREAM_RETRY_BASE_MS = 4_000;
const STREAM_RETRY_MAX_MS = 30_000;

export interface SocContextValue {
  /** null 表示「全部批次」 */
  selectedBatchId: string | null;
  setSelectedBatchId: (batchId: string | null) => void;
  batches: BatchSummary[];
  batchesLoading: boolean;
  refreshBatches: () => Promise<void>;
  capabilities: SystemCapabilities | null;
  refreshCapabilities: () => Promise<void>;
  clearBatchesModalOpen: boolean;
  openClearBatchesModal: () => void;
  closeClearBatchesModal: () => void;
  clearAllBatchesAndReset: () => Promise<void>;
  llmConfigModalOpen: boolean;
  openLlmConfigModal: () => void;
  closeLlmConfigModal: () => void;
  streamStatus: StreamStatus;
  activeReplay: ReplaySession | null;
  setActiveReplay: Dispatch<SetStateAction<ReplaySession | null>>;
  replayProgress: ReplayProgress | null;
  /** 最多保留最新 40 条 SSE 实时告警，按 `alert_id` 去重 */
  liveAlerts: Alert[];
  /** 每次 SSE 推送或手动触发都会递增，页面据此重取数据 */
  dataVersion: number;
  bumpDataVersion: () => void;
  startScenarioReplay: (scenarioId: string, speed?: ReplaySpeed) => Promise<ReplaySession>;
}

const SocContext = createContext<SocContextValue | null>(null);

export function SocProvider({ children }: { children: ReactNode }) {
  const [selectedBatchId, setSelectedBatchId] = useState<string | null>(null);
  const [batches, setBatches] = useState<BatchSummary[]>([]);
  const [batchesLoading, setBatchesLoading] = useState(false);
  const [capabilities, setCapabilities] = useState<SystemCapabilities | null>(null);
  const [clearBatchesModalOpen, setClearBatchesModalOpen] = useState(false);
  const [llmConfigModalOpen, setLlmConfigModalOpen] = useState(false);
  const [streamStatus, setStreamStatus] = useState<StreamStatus>('connecting');
  const [activeReplay, setActiveReplay] = useState<ReplaySession | null>(null);
  const [replayProgress, setReplayProgress] = useState<ReplayProgress | null>(null);
  const [liveAlerts, setLiveAlerts] = useState<Alert[]>([]);
  const [dataVersion, setDataVersion] = useState(0);

  /** 请求序号与 SSE 版本递增防抖计时器：避免慢响应覆盖及告警突发导致的连环重拉。 */
  const batchesRequestRef = useRef(0);
  const capabilitiesRequestRef = useRef(0);
  const dataVersionTimerRef = useRef<number | null>(null);

  const bumpDataVersion = useCallback(() => {
    if (dataVersionTimerRef.current !== null) return;
    dataVersionTimerRef.current = window.setTimeout(() => {
      dataVersionTimerRef.current = null;
      setDataVersion((version) => version + 1);
    }, 250);
  }, []);

  useEffect(() => {
    return () => {
      if (dataVersionTimerRef.current !== null) {
        window.clearTimeout(dataVersionTimerRef.current);
      }
    };
  }, []);

  const refreshBatches = useCallback(async () => {
    const requestId = ++batchesRequestRef.current;
    setBatchesLoading(true);
    try {
      const items = await listBatches();
      if (requestId !== batchesRequestRef.current) return;
      setBatches(items);
      // 选中的批次已被删除时回落到「全部批次」，避免页面按不存在的 ID 查出空结果
      setSelectedBatchId((current) =>
        current && !items.some((item) => item.batch_id === current) ? null : current,
      );
    } catch (error) {
      console.warn('[SocContext] 批次列表刷新失败', error);
    } finally {
      if (requestId === batchesRequestRef.current) {
        setBatchesLoading(false);
      }
    }
  }, []);

  const loadCapabilities = useCallback(async () => {
    const requestId = ++capabilitiesRequestRef.current;
    try {
      const next = await getCapabilities();
      if (requestId === capabilitiesRequestRef.current) {
        setCapabilities(next);
      }
    } catch (error) {
      console.warn('[SocContext] 平台能力获取失败', error);
    }
  }, []);

  const handleEvent = useCallback(
    (event: SSEEvent) => {
      switch (event.event) {
        case 'replay_progress': {
          const progress = event.data;
          setReplayProgress(progress);
          // 同步会话快照的进度，保证控制条与回放页读到同一份数字
          setActiveReplay((session) =>
            session && session.session_id === progress.session_id
              ? {
                  ...session,
                  processed_lines: progress.processed_lines,
                  total_lines: progress.total_lines,
                }
              : session,
          );
          break;
        }
        case 'alert_created': {
          const alert = event.data;
          setLiveAlerts((previous) =>
            [alert, ...previous.filter((item) => item.alert_id !== alert.alert_id)].slice(
              0,
              LIVE_ALERT_LIMIT,
            ),
          );
          bumpDataVersion();
          break;
        }
        case 'incident_updated': {
          bumpDataVersion();
          break;
        }
        case 'replay_completed': {
          const completed = event.data;
          void refreshBatches();
          setActiveReplay((session) =>
            session && session.session_id === completed.session_id
              ? { ...session, status: 'completed' }
              : session,
          );
          setReplayProgress((progress) =>
            progress && progress.session_id === completed.session_id
              ? {
                  ...progress,
                  processed_lines: progress.total_lines,
                  total_events: completed.total_events,
                  total_alerts: completed.total_alerts,
                }
              : progress,
          );
          bumpDataVersion();
          break;
        }
      }
    },
    [bumpDataVersion, refreshBatches],
  );

  /** 用 ref 转接最新回调，保证 SSE 长连接只建立一次。 */
  const handleEventRef = useRef(handleEvent);
  useEffect(() => {
    handleEventRef.current = handleEvent;
  }, [handleEvent]);

  // 初始化：批次列表 + 平台能力
  useEffect(() => {
    void refreshBatches();
    void loadCapabilities();
  }, [loadCapabilities, refreshBatches]);

  // SSE 长连接：断线后退避重连，保证后端晚启动 / 重启后仍能自动恢复实时推送
  useEffect(() => {
    let disposed = false;
    let closeStream: (() => void) | null = null;
    let retryTimer: number | undefined;
    let attempts = 0;

    const connect = () => {
      if (disposed) return;
      setStreamStatus('connecting');
      closeStream = subscribeSSE({
        onOpen: () => {
          if (disposed) return;
          attempts = 0;
          setStreamStatus('live');
          // 连接恢复意味着后端可能刚启动或重启过，顺带把基础数据补齐
          void refreshBatches();
          void loadCapabilities();
        },
        onError: () => {
          if (disposed) return;
          setStreamStatus('unavailable');
          closeStream?.();
          closeStream = null;
          if (retryTimer === undefined) {
            attempts += 1;
            const delay = Math.min(
              STREAM_RETRY_BASE_MS * 2 ** (attempts - 1),
              STREAM_RETRY_MAX_MS,
            );
            retryTimer = window.setTimeout(() => {
              retryTimer = undefined;
              connect();
            }, delay);
          }
        },
        onEvent: (event) => {
          if (!disposed) handleEventRef.current(event);
        },
      });
    };

    connect();

    return () => {
      disposed = true;
      if (retryTimer !== undefined) {
        window.clearTimeout(retryTimer);
      }
      closeStream?.();
      closeStream = null;
    };
  }, [loadCapabilities, refreshBatches]);

  const startScenarioReplay = useCallback(
    async (scenarioId: string, speed: ReplaySpeed = 5): Promise<ReplaySession> => {
      const session = await startReplay({ scenario_id: scenarioId, speed });
      setActiveReplay(session);
      // 上一场回放的进度不再适用；新进度由 SSE 的 replay_progress 事件填充
      setReplayProgress(null);
      void refreshBatches();
      bumpDataVersion();
      return session;
    },
    [bumpDataVersion, refreshBatches],
  );

  const openClearBatchesModal = useCallback(() => setClearBatchesModalOpen(true), []);
  const closeClearBatchesModal = useCallback(() => setClearBatchesModalOpen(false), []);

  const clearAllBatchesAndReset = useCallback(async () => {
    const { cleared } = await clearAllBatches();
    if (!cleared) throw new Error('清空批次失败');
    setSelectedBatchId(null);
    setLiveAlerts([]);
    setActiveReplay(null);
    setReplayProgress(null);
    setBatches([]);
    bumpDataVersion();
    void refreshBatches();
  }, [refreshBatches, bumpDataVersion]);

  const openLlmConfigModal = useCallback(() => {
    setLlmConfigModalOpen(true);
  }, []);

  const closeLlmConfigModal = useCallback(() => {
    setLlmConfigModalOpen(false);
  }, []);

  const value = useMemo<SocContextValue>(
    () => ({
      selectedBatchId,
      setSelectedBatchId,
      batches,
      batchesLoading,
      refreshBatches,
      capabilities,
      refreshCapabilities: loadCapabilities,
      clearBatchesModalOpen,
      openClearBatchesModal,
      closeClearBatchesModal,
      clearAllBatchesAndReset,
      llmConfigModalOpen,
      openLlmConfigModal,
      closeLlmConfigModal,
      streamStatus,
      activeReplay,
      setActiveReplay,
      replayProgress,
      liveAlerts,
      dataVersion,
      bumpDataVersion,
      startScenarioReplay,
    }),
    [
      selectedBatchId,
      batches,
      batchesLoading,
      refreshBatches,
      capabilities,
      loadCapabilities,
      clearBatchesModalOpen,
      openClearBatchesModal,
      closeClearBatchesModal,
      clearAllBatchesAndReset,
      llmConfigModalOpen,
      openLlmConfigModal,
      closeLlmConfigModal,
      streamStatus,
      activeReplay,
      replayProgress,
      liveAlerts,
      dataVersion,
      bumpDataVersion,
      startScenarioReplay,
    ],
  );

  return <SocContext.Provider value={value}>{children}</SocContext.Provider>;
}

export function useSoc(): SocContextValue {
  const value = useContext(SocContext);
  if (!value) {
    throw new Error(
      'useSoc() 必须在 <SocProvider> 内部调用：请在 App.tsx 中用 <SocProvider> 包裹 <Layout />',
    );
  }
  return value;
}
