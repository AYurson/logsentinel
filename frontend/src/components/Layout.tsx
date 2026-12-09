import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import { Link, NavLink, Outlet, useLocation } from 'react-router-dom';
import {
  ArrowRight,
  ChevronDown,
  FileSearch,
  LayoutDashboard,
  ListChecks,
  Menu,
  Pause,
  Play,
  RefreshCw,
  ShieldAlert,
  SlidersHorizontal,
  Square,
  X,
} from 'lucide-react';
import type { LucideIcon } from 'lucide-react';
import { pauseReplay, resumeReplay, stopReplay } from '../api/client';
import { useSoc } from '../context/SocContext';
import type { StreamStatus } from '../context/SocContext';
import type { BatchSummary, HealthResponse } from '../types/api';
import { LlmConfigModal } from './LlmConfigModal';

/* ------------------------------------------------------------------ */
/* 导航与页面元信息                                                      */
/* ------------------------------------------------------------------ */

interface NavItem {
  to: string;
  label: string;
  summary: string;
  icon: LucideIcon;
  /** 仅 `/` 需要精确匹配，避免它始终处于激活态 */
  end?: boolean;
}

const NAV_ITEMS: NavItem[] = [
  {
    to: '/',
    label: '态势总览',
    summary: '安全与隐私风险全景：风险评分、双域趋势与实时告警流',
    icon: LayoutDashboard,
    end: true,
  },
  {
    to: '/ingest',
    label: '日志接入与回放',
    summary: '三套仿真剧本实时回放、离线文件上传与 HTTP 上报接入',
    icon: Play,
  },
  {
    to: '/incidents',
    label: '安全与隐私事件',
    summary: '双域事件聚合、跨日志攻击链、关系图谱与研判处置',
    icon: ShieldAlert,
  },
  {
    to: '/logs',
    label: '原始日志检索',
    summary: '归一化事件多条件检索，展开查看原始日志行与 metadata',
    icon: FileSearch,
  },
  {
    to: '/rules',
    label: '规则管理',
    summary: '检测规则清单、在线启停与阈值 / 时间窗微调',
    icon: ListChecks,
  },
];

/* ------------------------------------------------------------------ */
/* 后端健康探测                                                         */
/* ------------------------------------------------------------------ */

type HealthStatus = 'checking' | 'online' | 'offline';

interface HealthState {
  status: HealthStatus;
  database: string | null;
  /** 最近一次探测完成时间（epoch ms） */
  checkedAt: number | null;
}

const HEALTH_POLL_MS = 15_000;

/** 轮询 `GET /api/v1/health`：后端离线时界面如实显示离线，不做假在线。 */
function useBackendHealth() {
  const [state, setState] = useState<HealthState>({
    status: 'checking',
    database: null,
    checkedAt: null,
  });
  const [recheckToken, setRecheckToken] = useState(0);
  const [rechecking, setRechecking] = useState(false);

  useEffect(() => {
    const controller = new AbortController();
    let timer: number | undefined;
    let cancelled = false;

    const probe = async () => {
      try {
        const response = await fetch('/api/v1/health', {
          signal: controller.signal,
          headers: { Accept: 'application/json' },
          cache: 'no-store',
        });
        if (!response.ok) {
          throw new Error(`HTTP ${response.status}`);
        }
        const body = (await response.json()) as HealthResponse;
        if (cancelled) return;
        setState({ status: 'online', database: body.database ?? null, checkedAt: Date.now() });
      } catch {
        if (cancelled) return;
        setState({ status: 'offline', database: null, checkedAt: Date.now() });
      } finally {
        if (!cancelled) {
          setRechecking(false);
          timer = window.setTimeout(probe, HEALTH_POLL_MS);
        }
      }
    };

    void probe();

    return () => {
      cancelled = true;
      controller.abort();
      if (timer !== undefined) {
        window.clearTimeout(timer);
      }
    };
  }, [recheckToken]);

  const recheck = useCallback(() => {
    setRechecking(true);
    setRecheckToken((token) => token + 1);
  }, []);

  return { ...state, rechecking, recheck };
}

const HEALTH_META: Record<HealthStatus, { label: string; dot: string; text: string; hint: string }> = {
  checking: {
    label: '检测中',
    dot: 'bg-info',
    text: 'text-ink-muted',
    hint: '正在探测 GET /api/v1/health',
  },
  online: {
    label: '在线',
    dot: 'bg-baseline',
    text: 'text-ink',
    hint: 'GET /api/v1/health 响应正常',
  },
  offline: {
    label: '离线',
    dot: 'bg-ink-faint',
    text: 'text-ink-muted',
    hint: '后端未启动或不可达，请检查 127.0.0.1:8000',
  },
};

/** SSE 指示灯：状态由 SocContext 的长连接给出（live 翠绿脉冲 / connecting 青蓝 / unavailable 琥珀）。 */
const STREAM_META: Record<StreamStatus, { label: string; dot: string; text: string; hint: string }> = {
  connecting: {
    label: '连接中',
    dot: 'bg-info',
    text: 'text-ink-muted',
    hint: '正在订阅 /api/v1/stream/events',
  },
  live: {
    label: '实时',
    dot: 'bg-baseline',
    text: 'text-baseline',
    hint: 'SSE 已连接，实时接收回放进度与告警推送',
  },
  unavailable: {
    label: '不可用',
    dot: 'bg-caution',
    text: 'text-caution',
    hint: 'SSE 暂不可用，后台按退避自动重连；REST 查询不受影响',
  },
};

const BATCH_MODE_LABEL: Record<BatchSummary['mode'], string> = {
  upload: '上传',
  replay: '回放',
  push: '推送',
};

const BATCH_STATUS_META: Record<BatchSummary['status'], { label: string; dot: string }> = {
  pending: { label: '排队中', dot: 'bg-ink-faint' },
  running: { label: '运行中', dot: 'bg-info' },
  completed: { label: '已完成', dot: 'bg-baseline' },
  failed: { label: '失败', dot: 'bg-security-critical' },
  stopped: { label: '已停止', dot: 'bg-ink-muted' },
};

/* ------------------------------------------------------------------ */
/* 基础部件                                                             */
/* ------------------------------------------------------------------ */

/** 品牌标识：左半安全红、右半隐私紫的双色盾，对应产品的双风险域定位。 */
function BrandMark() {
  return (
    <svg
      className="h-5 w-5 shrink-0"
      viewBox="0 0 24 24"
      role="img"
      aria-label="LogSentinel"
    >
      <path fill="#F43F5E" d="M11 2.6 4 5.4v6.1c0 4.6 3 8.3 7 9.9z" />
      <path fill="#A855F7" d="M13 2.6l7 2.8v6.1c0 4.6-3 8.3-7 9.9z" />
    </svg>
  );
}

function Lamp({ tone, pulse = false }: { tone: string; pulse?: boolean }) {
  return (
    <span className="relative flex h-2 w-2 shrink-0" aria-hidden="true">
      {pulse && (
        <span className={`absolute inline-flex h-full w-full animate-ping rounded-full opacity-60 ${tone}`} />
      )}
      <span className={`relative inline-flex h-2 w-2 rounded-full ${tone}`} />
    </span>
  );
}

function StatusCell({
  label,
  className = '',
  children,
}: {
  label: string;
  className?: string;
  children: ReactNode;
}) {
  return (
    <div
      className={`flex h-14 items-center gap-2 border-l border-line px-3 first:border-l-0 sm:px-4 ${className}`}
    >
      <span className="hidden text-[11px] text-ink-faint md:inline">{label}</span>
      {children}
    </div>
  );
}

function formatClock(epochMs: number): string {
  return new Date(epochMs).toLocaleTimeString('zh-CN', { hour12: false });
}

function formatCount(value: number): string {
  return Number.isFinite(value) ? Math.round(value).toLocaleString('en-US') : '0';
}

/** 批次创建时间：只展示到分钟，完整 ISO 值放在 title 里。 */
function formatTimestamp(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleString('zh-CN', {
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  });
}

/* ------------------------------------------------------------------ */
/* 顶部状态条：批次选择器                                                */
/* ------------------------------------------------------------------ */

function BatchSelector() {
  const { selectedBatchId, setSelectedBatchId, batches, batchesLoading, refreshBatches } = useSoc();
  const [open, setOpen] = useState(false);
  const containerRef = useRef<HTMLDivElement>(null);

  const selected = useMemo(
    () => batches.find((batch) => batch.batch_id === selectedBatchId) ?? null,
    [batches, selectedBatchId],
  );

  const totals = useMemo(
    () =>
      batches.reduce(
        (acc, batch) => ({
          events: acc.events + batch.total_events,
          alerts: acc.alerts + batch.total_alerts,
        }),
        { events: 0, alerts: 0 },
      ),
    [batches],
  );

  // 点击面板外或按 Esc 收起
  useEffect(() => {
    if (!open) return;
    const onPointerDown = (event: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(event.target as Node)) {
        setOpen(false);
      }
    };
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setOpen(false);
    };
    document.addEventListener('mousedown', onPointerDown);
    document.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('mousedown', onPointerDown);
      document.removeEventListener('keydown', onKeyDown);
    };
  }, [open]);

  const triggerLabel = selected ? selected.name : '全部批次';
  const triggerTitle = selected
    ? `${selected.name} · 事件 ${formatCount(selected.total_events)} · 告警 ${formatCount(selected.total_alerts)}`
    : `全部批次（共 ${batches.length} 个）· 事件 ${formatCount(totals.events)} · 告警 ${formatCount(totals.alerts)}`;

  const select = (batchId: string | null) => {
    setSelectedBatchId(batchId);
    setOpen(false);
  };

  return (
    <div ref={containerRef} className="relative flex items-center gap-1">
      <button
        type="button"
        onClick={() => setOpen((value) => !value)}
        aria-haspopup="listbox"
        aria-expanded={open}
        title={triggerTitle}
        className="flex max-w-[165px] items-center gap-1.5 rounded border border-line bg-surface px-2 py-1 text-[12px] text-ink transition-colors hover:border-line-strong 2xl:max-w-[230px]"
      >
        <span className="truncate">{triggerLabel}</span>
        <ChevronDown
          className={`h-3 w-3 shrink-0 text-ink-faint transition-transform ${open ? 'rotate-180' : ''}`}
          aria-hidden="true"
        />
      </button>

      <button
        type="button"
        onClick={() => void refreshBatches()}
        className="rounded p-1 text-ink-faint transition-colors hover:text-ink"
        aria-label="刷新批次列表"
        title="刷新批次列表（GET /api/v1/batches）"
      >
        <RefreshCw
          className={`h-3.5 w-3.5 ${batchesLoading ? 'animate-spin' : ''}`}
          aria-hidden="true"
        />
      </button>

      {open && (
        <div
          className="absolute right-0 top-full z-30 mt-1 w-[320px] overflow-hidden rounded-md border border-line-strong bg-surface-raised sm:w-[360px]"
          role="listbox"
          aria-label="分析批次"
        >
          <div className="flex items-center justify-between border-b border-line px-3 py-2">
            <span className="eyebrow">分析批次</span>
            <span className="mono text-[10px] text-ink-faint">
              {batchesLoading ? '刷新中…' : `${batches.length} 个历史批次`}
            </span>
          </div>

          <div className="max-h-[320px] overflow-y-auto">
            <button
              type="button"
              role="option"
              aria-selected={selectedBatchId === null}
              onClick={() => select(null)}
              className={`flex w-full flex-col gap-1 border-b border-line px-3 py-2 text-left transition-colors ${
                selectedBatchId === null ? 'bg-surface' : 'hover:bg-surface/60'
              }`}
            >
              <div className="flex items-center gap-2">
                <span className="truncate text-[12px] text-ink">全部批次</span>
                {selectedBatchId === null && (
                  <span className="mono ml-auto shrink-0 text-[10px] text-info">当前</span>
                )}
              </div>
              <div className="mono flex items-center gap-3 text-[11px] text-ink-muted">
                <span>事件 {formatCount(totals.events)}</span>
                <span>告警 {formatCount(totals.alerts)}</span>
                <span className="ml-auto text-[10px] text-ink-faint">{batches.length} 个</span>
              </div>
            </button>

            {batches.length === 0 ? (
              <div className="px-3 py-4">
                <p className="text-[12px] text-ink-muted">
                  {batchesLoading ? '正在读取批次列表…' : '暂无历史批次'}
                </p>
                {!batchesLoading && (
                  <Link
                    to="/ingest"
                    onClick={() => setOpen(false)}
                    className="mt-2 inline-flex items-center gap-1 text-[11px] text-info hover:underline"
                  >
                    前往日志接入启动剧本回放
                    <ArrowRight className="h-3 w-3" aria-hidden="true" />
                  </Link>
                )}
              </div>
            ) : (
              batches.map((batch) => {
                const isSelected = batch.batch_id === selectedBatchId;
                const status = BATCH_STATUS_META[batch.status];
                return (
                  <button
                    key={batch.batch_id}
                    type="button"
                    role="option"
                    aria-selected={isSelected}
                    onClick={() => select(batch.batch_id)}
                    title={batch.batch_id}
                    className={`flex w-full flex-col gap-1 border-b border-line px-3 py-2 text-left transition-colors last:border-b-0 ${
                      isSelected ? 'bg-surface' : 'hover:bg-surface/60'
                    }`}
                  >
                    <div className="flex items-center gap-2">
                      <span
                        className={`h-1.5 w-1.5 shrink-0 rounded-full ${status.dot}`}
                        title={status.label}
                        aria-hidden="true"
                      />
                      <span className="truncate text-[12px] text-ink">{batch.name}</span>
                      {isSelected && (
                        <span className="mono ml-auto shrink-0 text-[10px] text-info">当前</span>
                      )}
                      <span
                        className={`mono shrink-0 text-[10px] text-ink-faint ${isSelected ? '' : 'ml-auto'}`}
                      >
                        {BATCH_MODE_LABEL[batch.mode]}
                      </span>
                    </div>
                    <div className="mono flex items-center gap-3 pl-3.5 text-[11px] text-ink-muted">
                      <span className="text-[10px] text-ink-faint">{batch.batch_id.slice(0, 8)}</span>
                      <span>事件 {formatCount(batch.total_events)}</span>
                      <span>告警 {formatCount(batch.total_alerts)}</span>
                      <span className="ml-auto text-[10px] text-ink-faint">
                        {formatTimestamp(batch.created_at)}
                      </span>
                    </div>
                  </button>
                );
              })
            )}
          </div>
        </div>
      )}
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* 实时回放控制条                                                       */
/* ------------------------------------------------------------------ */

type ReplayAction = 'pause' | 'resume' | 'stop';

function ReplayControlBar() {
  const { activeReplay, setActiveReplay, replayProgress } = useSoc();
  const [pending, setPending] = useState<ReplayAction | null>(null);
  const [error, setError] = useState<string | null>(null);

  const sessionId = activeReplay?.session_id ?? null;

  // 切换会话时清掉上一场的操作态与错误提示
  useEffect(() => {
    setPending(null);
    setError(null);
  }, [sessionId]);

  const isRunning = activeReplay?.status === 'running';
  const isPaused = activeReplay?.status === 'paused';

  if (!activeReplay || (!isRunning && !isPaused)) return null;

  const progress =
    replayProgress && replayProgress.session_id === activeReplay.session_id ? replayProgress : null;
  const processed = progress?.processed_lines ?? activeReplay.processed_lines;
  const total = progress?.total_lines ?? activeReplay.total_lines;
  const percent = total > 0 ? Math.min(100, (processed / total) * 100) : 0;

  const run = async (action: ReplayAction) => {
    setPending(action);
    setError(null);
    try {
      const session =
        action === 'pause'
          ? await pauseReplay(activeReplay.session_id)
          : action === 'resume'
            ? await resumeReplay(activeReplay.session_id)
            : await stopReplay(activeReplay.session_id);
      setActiveReplay(session);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : '回放控制失败，请查看后端日志');
    } finally {
      setPending(null);
    }
  };

  return (
    <div
      className="border-b border-line bg-surface px-4 py-2 lg:px-6"
      role="region"
      aria-label="实时回放控制"
    >
      <div className="mx-auto flex w-full max-w-[1680px] flex-wrap items-center gap-x-4 gap-y-2">
        <div className="flex items-center gap-2">
          <Lamp tone={isRunning ? 'bg-info' : 'bg-ink-faint'} pulse={isRunning} />
          <span className="text-[12px] text-ink">{isRunning ? '实时回放中' : '回放已暂停'}</span>
          <span className="mono hidden text-[11px] text-ink-faint sm:inline">
            {activeReplay.scenario_id}
          </span>
          <span className="chip">
            {activeReplay.speed === 0 ? '极速' : `×${activeReplay.speed}`}
          </span>
        </div>

        <div className="flex min-w-[220px] flex-1 items-center gap-3">
          <div
            className="h-1 flex-1 overflow-hidden rounded-full bg-line"
            role="progressbar"
            aria-label="回放进度"
            aria-valuemin={0}
            aria-valuemax={total}
            aria-valuenow={processed}
          >
            <div
              className={`h-full rounded-full transition-[width] duration-300 ${
                isRunning ? 'bg-info' : 'bg-ink-muted'
              }`}
              style={{ width: `${percent}%` }}
            />
          </div>
          <span className="mono shrink-0 text-[11px] text-ink-muted">
            {formatCount(processed)} / {formatCount(total)} 行
          </span>
          <span className="mono hidden shrink-0 text-[11px] text-ink-faint md:inline">
            {percent.toFixed(0)}%
          </span>
        </div>

        {progress && (
          <span className="mono hidden shrink-0 text-[11px] text-ink-faint xl:inline">
            事件 {formatCount(progress.total_events)} · 告警 {formatCount(progress.total_alerts)}
          </span>
        )}

        <div className="flex items-center gap-1.5">
          {isRunning ? (
            <button
              type="button"
              className="btn"
              disabled={pending !== null}
              onClick={() => void run('pause')}
            >
              <Pause className="h-3.5 w-3.5" aria-hidden="true" />
              {pending === 'pause' ? '暂停中…' : '暂停'}
            </button>
          ) : (
            <button
              type="button"
              className="btn"
              disabled={pending !== null}
              onClick={() => void run('resume')}
            >
              <Play className="h-3.5 w-3.5" aria-hidden="true" />
              {pending === 'resume' ? '恢复中…' : '恢复'}
            </button>
          )}
          <button
            type="button"
            className="btn"
            disabled={pending !== null}
            onClick={() => void run('stop')}
          >
            <Square className="h-3 w-3" aria-hidden="true" />
            {pending === 'stop' ? '停止中…' : '停止'}
          </button>
          <Link to="/ingest" className="btn btn-primary">
            回放详情
            <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
          </Link>
        </div>
      </div>

      {error && <p className="mx-auto mt-1.5 w-full max-w-[1680px] text-[11px] text-security-critical">{error}</p>}
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* 侧边栏：平台能力面板                                                 */
/* ------------------------------------------------------------------ */

function CapabilityPanel() {
  const { capabilities, openLlmConfigModal } = useSoc();

  const parsers = capabilities?.parsers ?? null;
  const linux = parsers?.filter((item) => item.platform === 'linux') ?? [];
  const android = parsers?.filter((item) => item.platform === 'android') ?? [];
  const linuxReady = linux.length > 0 && linux.every((item) => item.status === 'ready');
  const androidReady = android.length > 0 && android.every((item) => item.status === 'ready');
  const llm = capabilities?.llm ?? null;

  const llmMeta = !llm
    ? { label: '待探测', dot: 'bg-ink-faint', text: 'text-ink-faint' }
    : llm.status === 'connected'
      ? { label: 'AI 联调已就绪', dot: 'bg-baseline', text: 'text-baseline' }
      : llm.status === 'degraded'
        ? { label: '降级 · 模板兜底', dot: 'bg-caution', text: 'text-caution' }
        : { label: '离线模板兜底', dot: 'bg-caution', text: 'text-caution' };

  return (
    <div className="shrink-0 border-t border-line p-3">
      <div className="rounded-md border border-line bg-surface/60 p-3">
        <div className="flex items-center justify-between">
          <span className="eyebrow">平台能力</span>
          <span className="mono text-[10px] text-ink-faint">
            {parsers ? `${linux.length} + ${android.length}` : '--'}
          </span>
        </div>

        <div className="mt-2.5">
          <div className="flex items-center justify-between text-[11px]">
            <span className="flex items-center gap-1.5 text-ink">
              <Lamp tone={!parsers ? 'bg-ink-faint' : linuxReady ? 'bg-baseline' : 'bg-caution'} />
              Linux 三源
            </span>
            <span
              className={
                !parsers ? 'text-ink-faint' : linuxReady ? 'text-baseline' : 'text-caution'
              }
            >
              {!parsers ? '待探测' : linuxReady ? '已就绪' : '部分就绪'}
            </span>
          </div>
          <div className="mt-1.5 flex flex-wrap gap-1">
            {linux.length > 0 ? (
              linux.map((item) => (
                <span
                  key={`${item.platform}-${item.source_type}`}
                  className="chip"
                  title={`${item.parser} · ${item.status}`}
                >
                  {item.source_type}
                </span>
              ))
            ) : (
              <span className="chip border-dashed text-ink-faint">未获取</span>
            )}
          </div>
        </div>

        <div className="mt-3 border-t border-line pt-2.5">
          <div className="flex items-center justify-between text-[11px]">
            <span className="flex items-center gap-1.5 text-ink-muted">
              <Lamp tone={!parsers ? 'bg-ink-faint' : androidReady ? 'bg-baseline' : 'bg-ink-faint'} />
              Android
            </span>
            <span className={androidReady ? 'text-baseline' : 'text-ink-faint'}>
              {!parsers ? '待探测' : androidReady ? '已就绪' : '二期契约预留'}
            </span>
          </div>
          <div className="mt-1.5 flex flex-wrap gap-1">
            {android.length > 0 ? (
              android.map((item) => (
                <span
                  key={`${item.platform}-${item.source_type}`}
                  className={`chip ${androidReady ? '' : 'border-dashed'}`}
                  title={`${item.parser} · ${item.status}`}
                >
                  {item.source_type}
                </span>
              ))
            ) : (
              <span className="chip border-dashed text-ink-faint">未获取</span>
            )}
          </div>
        </div>

        <div className="mt-3 border-t border-line pt-2.5">
          <div className="flex items-center justify-between gap-1 text-[11px]">
            <span className="flex items-center gap-1.5 text-ink-muted">
              <Lamp tone={llmMeta.dot} />
              LLM 研判
            </span>
            <button
              type="button"
              onClick={openLlmConfigModal}
              className="inline-flex items-center gap-1 rounded border border-line bg-canvas px-1.5 py-0.5 text-[10px] text-ink-muted transition-colors hover:border-info/50 hover:text-info"
              title="自定义 OpenAI 兼容 LLM 模型与 API Key"
            >
              <SlidersHorizontal className="h-2.5 w-2.5" aria-hidden="true" />
              配置模型
            </button>
          </div>
          <div className="mt-1.5 flex items-center justify-between gap-2 text-[10px]">
            <span className={llmMeta.text}>{llmMeta.label}</span>
            {llm ? (
              <span
                className="mono min-w-0 truncate text-ink-faint"
                title={`${llm.model} @ ${llm.base_url}`}
              >
                {llm.model}
              </span>
            ) : null}
          </div>
        </div>
      </div>
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* 布局骨架                                                             */
/* ------------------------------------------------------------------ */

export function Layout() {
  const location = useLocation();
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const health = useBackendHealth();
  const { streamStatus } = useSoc();

  const current = NAV_ITEMS.find((item) => item.to === location.pathname) ?? NAV_ITEMS[0];

  // 路由切换后回到主工作区顶部，并收起移动端导航
  useEffect(() => {
    window.scrollTo(0, 0);
    setMobileNavOpen(false);
  }, [location.pathname]);

  return (
    <div className="min-h-screen bg-canvas text-ink">
      {mobileNavOpen && (
        <div
          className="fixed inset-0 z-20 bg-black/60 lg:hidden"
          onClick={() => setMobileNavOpen(false)}
          aria-hidden="true"
        />
      )}

      {/* 左侧固定导航栏 */}
      <aside
        className={`fixed inset-y-0 left-0 z-30 flex w-56 flex-col border-r border-line bg-canvas transition-transform duration-200 lg:translate-x-0 ${
          mobileNavOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
        aria-label="主导航"
      >
        <div className="flex h-14 shrink-0 items-center gap-2.5 border-b border-line px-4">
          <BrandMark />
          <div className="min-w-0">
            <p className="truncate text-[14px] font-semibold leading-tight tracking-tight text-ink">
              LogSentinel
            </p>
            <p className="mt-0.5 truncate text-[10px] leading-tight text-ink-faint">
              安全与隐私日志运营中心
            </p>
          </div>
          <button
            type="button"
            className="ml-auto rounded p-1 text-ink-muted hover:text-ink lg:hidden"
            onClick={() => setMobileNavOpen(false)}
            aria-label="收起导航"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        <nav className="flex-1 overflow-y-auto px-3 py-4">
          <p className="eyebrow px-2 pb-2">核心视图</p>
          <ul className="space-y-0.5">
            {NAV_ITEMS.map((item) => (
              <li key={item.to}>
                <NavLink
                  to={item.to}
                  end={item.end}
                  className={({ isActive }) =>
                    `group relative flex items-center gap-2.5 rounded-md px-2.5 py-2 text-[13px] transition-colors ${
                      isActive
                        ? 'bg-surface text-ink'
                        : 'text-ink-muted hover:bg-surface/60 hover:text-ink'
                    }`
                  }
                >
                  {({ isActive }) => (
                    <>
                      <span
                        aria-hidden="true"
                        className={`absolute inset-y-2 left-0 w-0.5 rounded-full ${
                          isActive ? 'bg-info' : 'bg-transparent'
                        }`}
                      />
                      <item.icon
                        className={`h-4 w-4 shrink-0 ${
                          isActive ? 'text-info' : 'text-ink-faint group-hover:text-ink-muted'
                        }`}
                        strokeWidth={1.75}
                        aria-hidden="true"
                      />
                      <span className="truncate">{item.label}</span>
                    </>
                  )}
                </NavLink>
              </li>
            ))}
          </ul>
        </nav>

        {/* 平台能力状态（GET /api/v1/system/capabilities） */}
        <CapabilityPanel />
      </aside>

      {/* 主工作区 */}
      <div className="flex min-h-screen flex-col lg:pl-56">
        <div className="sticky top-0 z-10">
          <header className="flex h-14 items-center justify-between gap-4 border-b border-line bg-canvas px-4 lg:px-6">
            <div className="flex min-w-0 items-center gap-3">
              <button
                type="button"
                className="rounded p-1 text-ink-muted hover:text-ink lg:hidden"
                onClick={() => setMobileNavOpen(true)}
                aria-label="展开导航"
              >
                <Menu className="h-4 w-4" aria-hidden="true" />
              </button>
              <h1 className="shrink-0 whitespace-nowrap text-[15px] font-semibold tracking-tight text-ink">
                {current.label}
              </h1>
              <span className="mono hidden shrink-0 text-[11px] text-ink-faint 2xl:inline">
                {current.to}
              </span>
              <span className="hidden h-3.5 w-px shrink-0 bg-line xl:block" aria-hidden="true" />
              <p className="hidden min-w-0 truncate text-[12px] text-ink-muted xl:block">
                {current.summary}
              </p>
            </div>

            <div className="flex shrink-0 items-center">
              <StatusCell label="当前批次" className="hidden sm:flex">
                <BatchSelector />
              </StatusCell>

              <StatusCell label="SSE">
                <span
                  className="flex items-center gap-2"
                  role="status"
                  aria-live="polite"
                  title={STREAM_META[streamStatus].hint}
                >
                  <Lamp
                    tone={STREAM_META[streamStatus].dot}
                    pulse={streamStatus === 'live'}
                  />
                  <span className={`text-[12px] ${STREAM_META[streamStatus].text}`}>
                    {STREAM_META[streamStatus].label}
                  </span>
                </span>
              </StatusCell>

              <StatusCell label="后端">
                <span
                  className="flex items-center gap-2"
                  role="status"
                  aria-live="polite"
                  title={HEALTH_META[health.status].hint}
                >
                  <Lamp tone={HEALTH_META[health.status].dot} />
                  <span className={`text-[12px] ${HEALTH_META[health.status].text}`}>
                    {HEALTH_META[health.status].label}
                  </span>
                  {health.status === 'online' && health.database && (
                    <span className="mono hidden text-[11px] text-ink-faint xl:inline">
                      {health.database}
                    </span>
                  )}
                </span>
                <button
                  type="button"
                  onClick={health.recheck}
                  className="rounded p-1 text-ink-faint transition-colors hover:text-ink"
                  aria-label="重新检测后端健康状态"
                  title={
                    health.checkedAt
                      ? `上次检测 ${formatClock(health.checkedAt)} · 点击重新检测`
                      : '点击检测后端健康状态'
                  }
                >
                  <RefreshCw
                    className={`h-3.5 w-3.5 ${health.rechecking ? 'animate-spin' : ''}`}
                    aria-hidden="true"
                  />
                </button>
              </StatusCell>
            </div>
          </header>

          {/* 回放进行中 / 已暂停时出现的紧凑控制条 */}
          <ReplayControlBar />
        </div>

        <main className="mx-auto w-full max-w-[1680px] flex-1 px-4 py-4 lg:px-6 lg:py-5">
          <Outlet />
        </main>

        <footer className="mx-auto w-full max-w-[1680px] px-4 pb-4 lg:px-6">
          <p className="border-t border-line pt-3 text-[11px] text-ink-faint">
            LogSentinel · 全部视图数据实时取自 /api/v1，无本地假数据；实时推送走 SSE
          </p>
        </footer>
      </div>

      {/* 全局自定义 LLM 配置弹窗 */}
      <LlmConfigModal />
    </div>
  );
}
