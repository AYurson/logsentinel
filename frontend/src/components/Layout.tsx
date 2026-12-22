import { useEffect, useRef, useState } from 'react';
import { NavLink, Outlet, useLocation } from 'react-router-dom';
import {
  BarChart3,
  FileSearch,
  Layers,
  LayoutDashboard,
  ListChecks,
  Menu,
  Moon,
  Play,
  Plug,
  RefreshCw,
  Shield,
  ShieldAlert,
  Sun,
  Terminal,
  X,
} from 'lucide-react';
import type { LucideIcon } from 'lucide-react';
import { useSoc } from '../context/SocContext';
import { useTheme } from '../context/ThemeContext';
import type { StreamStatus } from '../context/SocContext';
import { useBackendHealth } from '../hooks/useBackendHealth';
import type { HealthStatus } from '../hooks/useBackendHealth';
import { cx, formatClockMs } from '../lib/format';
import { ClearBatchesModal } from './ui/ClearBatchesModal';
import { LlmConfigModal } from './LlmConfigModal';
import { BatchSelector } from './layout/BatchSelector';
import { CapabilityPanel } from './layout/CapabilityPanel';
import { ReplayControlBar } from './layout/ReplayControlBar';

interface NavItem {
  to: string;
  label: string;
  icon: LucideIcon;
  end?: boolean;
}

const NAV_ITEMS: NavItem[] = [
  { to: '/', label: '态势总览', icon: LayoutDashboard, end: true },
  { to: '/analytics', label: '风险统计', icon: BarChart3 },
  { to: '/incidents', label: '事件调查', icon: ShieldAlert },
  { to: '/ingest', label: '回放与上传', icon: Play },
  { to: '/api-ingest', label: 'API 接入', icon: Terminal },
  { to: '/mcp-connect', label: 'MCP 连接', icon: Plug },
  { to: '/batches', label: '批次管理', icon: Layers },
  { to: '/logs', label: '日志检索', icon: FileSearch },
  { to: '/rules', label: '规则管理', icon: ListChecks },
];

const HEALTH_META: Record<HealthStatus, { label: string; dot: string; text: string }> = {
  checking: { label: '检测中', dot: 'bg-info', text: 'text-ink-muted' },
  online: { label: '在线', dot: 'bg-baseline', text: 'text-ink-muted' },
  offline: { label: '离线', dot: 'bg-security-critical', text: 'text-fg-critical' },
};

const STREAM_LABEL: Record<StreamStatus, string> = {
  connecting: 'SSE 连接中',
  live: 'SSE 实时推送已连接',
  unavailable: 'SSE 暂不可用，后台自动重连',
};

function BrandMark() {
  return (
    <span
      className="brand-mark flex h-6 w-6 shrink-0 items-center justify-center rounded-md border border-line-strong/80 bg-surface text-ink-muted"
      aria-hidden="true"
    >
      <Shield className="h-3.5 w-3.5" strokeWidth={1.75} />
    </span>
  );
}

export function Layout() {
  const { pathname } = useLocation();
  const { streamStatus } = useSoc();
  const { theme, toggleTheme } = useTheme();
  const health = useBackendHealth();
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  const headerStackRef = useRef<HTMLDivElement>(null);
  const mobileAsideRef = useRef<HTMLElement>(null);
  const mobileMenuBtnRef = useRef<HTMLButtonElement>(null);

  const current =
    NAV_ITEMS.find((item) => (item.end ? pathname === item.to : pathname.startsWith(item.to))) ??
    NAV_ITEMS[0];

  useEffect(() => {
    setMobileNavOpen(false);
  }, [pathname]);

  useEffect(() => {
    const el = headerStackRef.current;
    if (!el) return;
    const sync = () => {
      document.documentElement.style.setProperty('--header-h', `${el.offsetHeight}px`);
    };
    sync();
    const observer = new ResizeObserver(sync);
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  useEffect(() => {
    if (!mobileNavOpen) return;
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';

    const focusables = () =>
      Array.from(
        mobileAsideRef.current?.querySelectorAll<HTMLElement>(
          'a[href], button:not([disabled]), [tabindex]:not([tabindex="-1"])',
        ) ?? [],
      );

    mobileAsideRef.current?.querySelector<HTMLButtonElement>('[data-mobile-close]')?.focus();

    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setMobileNavOpen(false);
        return;
      }
      if (event.key !== 'Tab') return;
      const list = focusables();
      if (list.length === 0) return;
      const first = list[0];
      const last = list[list.length - 1];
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
      mobileMenuBtnRef.current?.focus();
    };
  }, [mobileNavOpen]);

  const statusHint = [
    `后端：${HEALTH_META[health.status].label}${health.database ? ` (${health.database})` : ''}`,
    STREAM_LABEL[streamStatus],
    health.checkedAt ? `检测于 ${formatClockMs(health.checkedAt)}` : null,
  ]
    .filter(Boolean)
    .join(' · ');

  return (
    <div className="app-shell min-h-screen bg-canvas text-ink">
      {mobileNavOpen ? (
        <div
          className="fixed inset-0 z-40 bg-black/60 lg:hidden"
          onClick={() => setMobileNavOpen(false)}
          aria-hidden="true"
        />
      ) : null}

      <aside
        ref={mobileAsideRef}
        className={cx(
          'sidebar fixed inset-y-0 left-0 z-50 flex w-56 flex-col border-r border-line bg-surface-sunken transition-transform duration-150 lg:z-20 lg:translate-x-0',
          mobileNavOpen ? 'translate-x-0' : '-translate-x-full',
        )}
        aria-label="主导航"
      >
        <div className="sidebar-brand flex h-14 shrink-0 items-center gap-2.5 border-b border-line px-4">
          <BrandMark />
          <p className="truncate text-[15px] font-semibold tracking-tight text-ink">LogSentinel</p>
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
          <ul className="space-y-1">
            {NAV_ITEMS.map((item) => (
              <li key={item.to}>
                <NavLink
                  to={item.to}
                  end={item.end}
                  className={({ isActive }) =>
                    cx(
                      'nav-link group relative flex items-center gap-2.5 rounded-lg px-3 py-2 text-[13px] transition-colors',
                      isActive
                        ? 'bg-surface font-medium text-ink'
                        : 'text-ink-muted hover:bg-surface/60 hover:text-ink',
                    )
                  }
                >
                  {({ isActive }) => (
                    <>
                      <span
                        aria-hidden="true"
                        className={cx(
                          'nav-rail absolute inset-y-2 left-0 w-0.5 rounded-full',
                          isActive ? 'bg-ink-muted/80' : 'bg-transparent',
                        )}
                      />
                      <item.icon
                        className={cx(
                          'nav-icon h-4 w-4 shrink-0 transition-colors',
                          isActive
                            ? 'text-ink-muted'
                            : 'text-ink-faint/75 group-hover:text-ink-muted',
                        )}
                        strokeWidth={1.65}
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

      <div className="flex min-h-screen flex-col lg:pl-56 dark:lg:pl-[240px]">
        <div ref={headerStackRef} className="sticky top-0 z-10">
          <header className="app-header flex h-14 items-center justify-between gap-3 border-b border-line bg-canvas px-4 lg:px-8">
            <div className="flex min-w-0 items-center gap-2.5">
              <button
                ref={mobileMenuBtnRef}
                type="button"
                className="rounded p-1 text-ink-muted hover:text-ink lg:hidden"
                onClick={() => setMobileNavOpen(true)}
                aria-label="展开导航"
              >
                <Menu className="h-4 w-4" aria-hidden="true" />
              </button>
              <h1 className="shrink-0 whitespace-nowrap text-[16px] font-semibold tracking-tight text-ink">
                {current.label}
              </h1>
            </div>

            <div className="flex shrink-0 items-center gap-3">
              <BatchSelector />

              <button
                type="button"
                onClick={toggleTheme}
                aria-pressed={theme === 'light'}
                aria-label={theme === 'dark' ? '切换到浅色模式' : '切换到深色模式'}
                title={theme === 'dark' ? '切换到浅色模式' : '切换到深色模式'}
                className="theme-toggle inline-flex shrink-0 items-center gap-1.5 rounded-md border border-line bg-surface px-2 py-1 text-[12px] text-ink-muted transition-colors hover:border-line-strong hover:text-ink"
              >
                {theme === 'dark' ? (
                  <Sun className="h-3.5 w-3.5" aria-hidden="true" />
                ) : (
                  <Moon className="h-3.5 w-3.5" aria-hidden="true" />
                )}
                <span className="hidden sm:inline">{theme === 'dark' ? '浅色' : '深色'}</span>
              </button>

              <button
                type="button"
                onClick={health.recheck}
                className="hidden items-center gap-2 rounded-md border border-line bg-surface px-2.5 py-1 text-[12px] transition-colors hover:border-line-strong sm:inline-flex"
                aria-label="重新检测后端健康状态"
                title={statusHint}
              >
                <span className="relative flex h-2 w-2 shrink-0" aria-hidden="true">
                  {health.status === 'online' && streamStatus === 'live' ? (
                    <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-baseline opacity-40" />
                  ) : null}
                  <span
                    className={cx(
                      'relative inline-flex h-2 w-2 rounded-full',
                      HEALTH_META[health.status].dot,
                    )}
                  />
                </span>
                <span className={HEALTH_META[health.status].text}>
                  {HEALTH_META[health.status].label}
                </span>
                {health.rechecking ? (
                  <RefreshCw className="h-3 w-3 animate-spin text-ink-faint" aria-hidden="true" />
                ) : null}
              </button>
            </div>
          </header>

          <ReplayControlBar />
        </div>

        <main className="mx-auto w-full max-w-[1440px] dark:max-w-[1280px] flex-1 px-4 py-5 sm:px-6 lg:px-8 lg:py-6">
          <Outlet />
        </main>
      </div>

      <LlmConfigModal />
      <ClearBatchesModal />
    </div>
  );
}
