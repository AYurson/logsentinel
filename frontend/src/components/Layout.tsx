import { useEffect, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import { NavLink, Outlet, useLocation } from 'react-router-dom';
import {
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
import { useSoc } from '../context/SocContext';
import type { StreamStatus } from '../context/SocContext';
import { useBackendHealth } from '../hooks/useBackendHealth';
import type { HealthStatus } from '../hooks/useBackendHealth';
import { cx, formatClockMs } from '../lib/format';
import { LlmConfigModal } from './LlmConfigModal';
import { BatchSelector } from './layout/BatchSelector';
import { CapabilityPanel } from './layout/CapabilityPanel';
import { ReplayControlBar } from './layout/ReplayControlBar';

interface NavItem {
  to: string;
  label: string;
  summary: string;
  icon: LucideIcon;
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

function BrandMark() {
  return (
    <svg className="h-5 w-5 shrink-0" viewBox="0 0 24 24" role="img" aria-label="LogSentinel">
      <path fill="#F43F5E" d="M11 2.6 4 5.4v6.1c0 4.6 3 8.3 7 9.9z" />
      <path fill="#A855F7" d="M13 2.6l7 2.8v6.1c0 4.6-3 8.3-7 9.9z" />
    </svg>
  );
}

function Lamp({ tone, pulse = false }: { tone: string; pulse?: boolean }) {
  return (
    <span className="relative flex h-2 w-2 shrink-0" aria-hidden="true">
      {pulse ? (
        <span className={cx('absolute inline-flex h-full w-full animate-ping rounded-full opacity-60', tone)} />
      ) : null}
      <span className={cx('relative inline-flex h-2 w-2 rounded-full', tone)} />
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
      className={cx(
        'flex h-14 items-center gap-2 border-l border-line px-2.5 first:border-l-0 sm:px-4',
        className,
      )}
    >
      <span className="hidden text-[11px] text-ink-faint md:inline">{label}</span>
      {children}
    </div>
  );
}

export function Layout() {
  const location = useLocation();
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const health = useBackendHealth();
  const { streamStatus } = useSoc();

  const headerStackRef = useRef<HTMLDivElement>(null);
  const mobileMenuBtnRef = useRef<HTMLButtonElement>(null);
  const asideRef = useRef<HTMLElement>(null);
  const wasMobileNavOpenRef = useRef(false);

  const current = NAV_ITEMS.find((item) => item.to === location.pathname) ?? NAV_ITEMS[0];

  // 路由切换后回到顶部并收起移动端抽屉
  useEffect(() => {
    window.scrollTo(0, 0);
    setMobileNavOpen(false);
  }, [location.pathname]);

  // 同步顶部吸顶高度（含动态出现的回放控制条），供 IncidentsPage sticky 定位精准对齐
  useEffect(() => {
    const el = headerStackRef.current;
    if (!el || typeof ResizeObserver === 'undefined') return;
    const sync = () => {
      document.documentElement.style.setProperty('--header-h', `${el.offsetHeight}px`);
    };
    sync();
    const observer = new ResizeObserver(sync);
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  // 移动端抽屉焦点管理：打开时锁滚动并响应 Esc/Tab 圈闭，关闭时归还焦点
  useEffect(() => {
    if (!mobileNavOpen) {
      if (wasMobileNavOpenRef.current) {
        wasMobileNavOpenRef.current = false;
        mobileMenuBtnRef.current?.focus();
      }
      return;
    }
    wasMobileNavOpenRef.current = true;
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';

    const closeBtn = asideRef.current?.querySelector<HTMLButtonElement>('[data-mobile-close]');
    closeBtn?.focus();

    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        setMobileNavOpen(false);
        return;
      }
      if (event.key !== 'Tab' || !asideRef.current) return;
      const focusables = Array.from(
        asideRef.current.querySelectorAll<HTMLElement>('a[href], button:not([disabled])'),
      );
      if (focusables.length === 0) return;
      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    };

    document.addEventListener('keydown', onKeyDown);
    return () => {
      document.body.style.overflow = prevOverflow;
      document.removeEventListener('keydown', onKeyDown);
    };
  }, [mobileNavOpen]);

  return (
    <div className="min-h-screen bg-canvas text-ink">
      {mobileNavOpen ? (
        <div
          className="fixed inset-0 z-20 bg-black/60 lg:hidden"
          onClick={() => setMobileNavOpen(false)}
          aria-hidden="true"
        />
      ) : null}

      <aside
        ref={asideRef}
        className={cx(
          'fixed inset-y-0 left-0 z-30 flex w-56 flex-col border-r border-line bg-canvas transition-transform duration-200 lg:translate-x-0',
          mobileNavOpen ? 'translate-x-0' : '-translate-x-full',
        )}
        aria-label="主导航"
      >
        <div className="flex h-14 shrink-0 items-center gap-2.5 border-b border-line px-4">
          <BrandMark />
          <div className="min-w-0">
            <p className="truncate text-[14px] font-semibold leading-tight tracking-tight text-ink">
              LogSentinel
            </p>
            <p className="mt-0.5 truncate text-[11px] leading-tight text-ink-faint">
              安全与隐私日志运营中心
            </p>
          </div>
          <button
            type="button"
            data-mobile-close
            className="ml-auto rounded p-1 text-ink-muted hover:text-ink lg:hidden"
            onClick={() => setMobileNavOpen(false)}
            aria-label="收起导航"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        <nav className="flex-1 overflow-y-auto px-3 py-4">
          <p className="px-2 pb-2 text-[11px] font-medium text-ink-faint">核心视图</p>
          <ul className="space-y-0.5">
            {NAV_ITEMS.map((item) => (
              <li key={item.to}>
                <NavLink
                  to={item.to}
                  end={item.end}
                  className={({ isActive }) =>
                    cx(
                      'group relative flex items-center gap-2.5 rounded-md px-2.5 py-2 text-[13px] transition-colors',
                      isActive
                        ? 'bg-surface text-ink'
                        : 'text-ink-muted hover:bg-surface/60 hover:text-ink',
                    )
                  }
                >
                  {({ isActive }) => (
                    <>
                      <span
                        aria-hidden="true"
                        className={cx(
                          'absolute inset-y-2 left-0 w-0.5 rounded-full',
                          isActive ? 'bg-info' : 'bg-transparent',
                        )}
                      />
                      <item.icon
                        className={cx(
                          'h-4 w-4 shrink-0',
                          isActive ? 'text-info' : 'text-ink-faint group-hover:text-ink-muted',
                        )}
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

        <CapabilityPanel />
      </aside>

      <div className="flex min-h-screen flex-col lg:pl-56">
        <div ref={headerStackRef} className="sticky top-0 z-10">
          <header className="flex h-14 items-center justify-between gap-2 border-b border-line bg-canvas px-3 sm:px-4 lg:px-6">
            <div className="flex min-w-0 items-center gap-2 sm:gap-3">
              <button
                ref={mobileMenuBtnRef}
                type="button"
                className="rounded p-1 text-ink-muted hover:text-ink lg:hidden"
                onClick={() => setMobileNavOpen(true)}
                aria-label="展开导航"
              >
                <Menu className="h-4 w-4" aria-hidden="true" />
              </button>
              <h1 className="shrink-0 whitespace-nowrap text-[14px] font-semibold tracking-tight text-ink sm:text-[16px]">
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
              <StatusCell label="当前批次">
                <BatchSelector />
              </StatusCell>

              <StatusCell label="SSE" className="hidden sm:flex">
                <span
                  className="flex items-center gap-2"
                  role="status"
                  aria-live="polite"
                  title={STREAM_META[streamStatus].hint}
                >
                  <Lamp tone={STREAM_META[streamStatus].dot} pulse={streamStatus === 'live'} />
                  <span className={cx('text-[12px]', STREAM_META[streamStatus].text)}>
                    {STREAM_META[streamStatus].label}
                  </span>
                </span>
              </StatusCell>

              <StatusCell label="后端" className="hidden sm:flex">
                <span
                  className="flex items-center gap-2"
                  role="status"
                  aria-live="polite"
                  title={HEALTH_META[health.status].hint}
                >
                  <Lamp tone={HEALTH_META[health.status].dot} />
                  <span className={cx('text-[12px]', HEALTH_META[health.status].text)}>
                    {HEALTH_META[health.status].label}
                  </span>
                  {health.status === 'online' && health.database ? (
                    <span className="mono hidden text-[11px] text-ink-faint xl:inline">
                      {health.database}
                    </span>
                  ) : null}
                </span>
                <button
                  type="button"
                  onClick={health.recheck}
                  className="rounded p-1 text-ink-faint transition-colors hover:text-ink"
                  aria-label="重新检测后端健康状态"
                  title={
                    health.checkedAt
                      ? `上次检测 ${formatClockMs(health.checkedAt)} · 点击重新检测`
                      : '点击检测后端健康状态'
                  }
                >
                  <RefreshCw
                    className={cx('h-3.5 w-3.5', health.rechecking && 'animate-spin')}
                    aria-hidden="true"
                  />
                </button>
              </StatusCell>
            </div>
          </header>

          <ReplayControlBar />
        </div>

        <main className="mx-auto w-full max-w-[1680px] flex-1 px-3 py-4 sm:px-4 lg:px-6 lg:py-5">
          <Outlet />
        </main>

        <footer className="mx-auto w-full max-w-[1680px] px-3 pb-4 sm:px-4 lg:px-6">
          <p className="border-t border-line pt-3 text-[11px] text-ink-faint">
            LogSentinel · 全部视图数据实时取自 /api/v1，实时推送走 SSE
          </p>
        </footer>
      </div>

      <LlmConfigModal />
    </div>
  );
}
