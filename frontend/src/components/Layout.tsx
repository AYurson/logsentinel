import { useCallback, useEffect, useState } from 'react';
import type { ReactNode } from 'react';
import { NavLink, Outlet, useLocation } from 'react-router-dom';
import {
  ChevronDown,
  FileSearch,
  LayoutDashboard,
  ListChecks,
  Menu,
  Play,
  RefreshCw,
  ShieldAlert,
  X,
} from 'lucide-react';
import type { LucideIcon } from 'lucide-react';
import type { HealthResponse } from '../types/api';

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

const LINUX_SOURCES = ['auth', 'syslog', 'auditd'] as const;

/* ------------------------------------------------------------------ */
/* 后端健康探测与 SSE 连接状态                                           */
/* ------------------------------------------------------------------ */

type HealthStatus = 'checking' | 'online' | 'offline';

interface HealthState {
  status: HealthStatus;
  database: string | null;
  /** 最近一次探测完成时间（epoch ms） */
  checkedAt: number | null;
}

type StreamStatus = 'idle' | 'connecting' | 'live' | 'unavailable';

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

  return { ...state, rechecking, recheck, recheckToken };
}

/**
 * SSE 连接指示：后端在线后尝试订阅 `/api/v1/stream/events`。
 * Phase 1 该端点尚未实现，指示灯会如实显示「不可用」；Phase 3 上线后自动变为「实时」。
 */
function useEventStream(healthStatus: HealthStatus, recheckToken: number): StreamStatus {
  const [status, setStatus] = useState<StreamStatus>('idle');

  useEffect(() => {
    if (healthStatus !== 'online') {
      setStatus('idle');
      return;
    }

    setStatus('connecting');
    const source = new EventSource('/api/v1/stream/events');
    source.onopen = () => setStatus('live');
    source.onerror = () => {
      source.close();
      setStatus('unavailable');
    };

    return () => source.close();
  }, [healthStatus, recheckToken]);

  return status;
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

const STREAM_META: Record<StreamStatus, { label: string; dot: string; text: string; hint: string }> = {
  idle: {
    label: '未连接',
    dot: 'bg-ink-faint',
    text: 'text-ink-muted',
    hint: '后端离线，未建立 SSE 连接',
  },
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
    hint: '后端在线，但 /api/v1/stream/events 尚未提供（Phase 3 上线）',
  },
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

/* ------------------------------------------------------------------ */
/* 布局骨架                                                             */
/* ------------------------------------------------------------------ */

export function Layout() {
  const location = useLocation();
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const health = useBackendHealth();
  const stream = useEventStream(health.status, health.recheckToken);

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
                      <span className="mono ml-auto text-[10px] text-ink-faint">{item.to}</span>
                    </>
                  )}
                </NavLink>
              </li>
            ))}
          </ul>
        </nav>

        {/* 平台能力状态 */}
        <div className="shrink-0 border-t border-line p-3">
          <div className="rounded-md border border-line bg-surface/60 p-3">
            <div className="flex items-center justify-between">
              <span className="eyebrow">平台能力</span>
              <span className="mono text-[10px] text-ink-faint">3 + 1</span>
            </div>

            <div className="mt-2.5">
              <div className="flex items-center justify-between text-[11px]">
                <span className="flex items-center gap-1.5 text-ink">
                  <Lamp tone="bg-baseline" />
                  Linux 三源
                </span>
                <span className="text-baseline">已就绪</span>
              </div>
              <div className="mt-1.5 flex flex-wrap gap-1">
                {LINUX_SOURCES.map((source) => (
                  <span key={source} className="chip">
                    {source}
                  </span>
                ))}
              </div>
            </div>

            <div className="mt-3 border-t border-line pt-2.5">
              <div className="flex items-center justify-between text-[11px]">
                <span className="flex items-center gap-1.5 text-ink-muted">
                  <span className="h-2 w-2 shrink-0 rounded-full border border-ink-faint" aria-hidden="true" />
                  Android
                </span>
                <span className="text-ink-faint">二期契约预留</span>
              </div>
              <div className="mt-1.5 flex flex-wrap gap-1">
                <span className="chip border-dashed">logcat</span>
              </div>
            </div>
          </div>
        </div>
      </aside>

      {/* 主工作区 */}
      <div className="flex min-h-screen flex-col lg:pl-56">
        <header className="sticky top-0 z-10 flex h-14 items-center justify-between gap-4 border-b border-line bg-canvas px-4 lg:px-6">
          <div className="flex min-w-0 items-center gap-3">
            <button
              type="button"
              className="rounded p-1 text-ink-muted hover:text-ink lg:hidden"
              onClick={() => setMobileNavOpen(true)}
              aria-label="展开导航"
            >
              <Menu className="h-4 w-4" aria-hidden="true" />
            </button>
            <h1 className="truncate text-[15px] font-semibold tracking-tight text-ink">
              {current.label}
            </h1>
            <span className="mono hidden text-[11px] text-ink-faint sm:inline">{current.to}</span>
            <span className="hidden h-3.5 w-px bg-line xl:block" aria-hidden="true" />
            <p className="hidden truncate text-[12px] text-ink-muted xl:block">{current.summary}</p>
          </div>

          <div className="flex shrink-0 items-center">
            <StatusCell label="当前批次" className="hidden sm:flex">
              <button
                type="button"
                disabled
                title="Phase 3 接入 GET /api/v1/batches 后可在此切换分析批次"
                className="mono flex items-center gap-1.5 rounded border border-dashed border-line-strong px-2 py-1 text-[11px] text-ink-muted disabled:cursor-not-allowed"
              >
                未选择
                <ChevronDown className="h-3 w-3 text-ink-faint" aria-hidden="true" />
              </button>
            </StatusCell>

            <StatusCell label="SSE">
              <span
                className="flex items-center gap-2"
                role="status"
                aria-live="polite"
                title={STREAM_META[stream].hint}
              >
                <Lamp tone={STREAM_META[stream].dot} pulse={stream === 'live'} />
                <span className={`text-[12px] ${STREAM_META[stream].text}`}>
                  {STREAM_META[stream].label}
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

        <main className="mx-auto w-full max-w-[1680px] flex-1 px-4 py-4 lg:px-6 lg:py-5">
          <Outlet />
        </main>

        <footer className="mx-auto w-full max-w-[1680px] px-4 pb-4 lg:px-6">
          <p className="border-t border-line pt-3 text-[11px] text-ink-faint">
            Phase 1 前端骨架 · 路由、状态条与数据契约已就位，业务数据将在 Phase 3 / Phase 4 接入
          </p>
        </footer>
      </div>
    </div>
  );
}
