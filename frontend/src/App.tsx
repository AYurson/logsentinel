import { Component, Suspense, lazy } from 'react';
import type { ErrorInfo, ReactNode } from 'react';
import { AlertTriangle, RotateCcw } from 'lucide-react';
import { Navigate, Route, Routes } from 'react-router-dom';
import { Layout } from './components/Layout';
import { EmptyState } from './components/ui/EmptyState';
import { SocProvider } from './context/SocContext';

const DashboardPage = lazy(() =>
  import('./pages/DashboardPage').then((m) => ({ default: m.DashboardPage })),
);
const IngestPage = lazy(() => import('./pages/IngestPage').then((m) => ({ default: m.IngestPage })));
const IncidentsPage = lazy(() =>
  import('./pages/IncidentsPage').then((m) => ({ default: m.IncidentsPage })),
);
const LogsPage = lazy(() => import('./pages/LogsPage').then((m) => ({ default: m.LogsPage })));
const RulesPage = lazy(() => import('./pages/RulesPage').then((m) => ({ default: m.RulesPage })));

interface ErrorBoundaryState {
  error: Error | null;
}

export class RouteErrorBoundary extends Component<{ children: ReactNode }, ErrorBoundaryState> {
  state: ErrorBoundaryState = { error: null };

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error('[LogSentinel UI ErrorBoundary]', error, info.componentStack);
  }

  render() {
    if (this.state.error) {
      return (
        <div className="panel mx-auto my-12 max-w-lg px-6 py-10">
          <EmptyState
            icon={<AlertTriangle className="h-5 w-5 text-security-critical" aria-hidden="true" />}
            title="当前视图渲染异常"
            description={this.state.error.message || '请重置当前页面状态或返回总览。'}
            action={
              <button
                type="button"
                className="btn"
                onClick={() => this.setState({ error: null })}
              >
                <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                恢复视图
              </button>
            }
          />
        </div>
      );
    }
    return this.props.children;
  }
}

function RouteFallback() {
  return (
    <div className="panel px-4 py-8 text-center font-mono text-[11px] text-ink-faint" role="status">
      正在加载视图模块…
    </div>
  );
}

/**
 * LogSentinel 主路由树（docs/architecture.md 9.2 节五大页面）
 * 采用路由级懒加载拆包，统一包裹在 SocProvider 与 RouteErrorBoundary 中。
 */
export default function App() {
  return (
    <SocProvider>
      <RouteErrorBoundary>
        <Suspense fallback={<RouteFallback />}>
          <Routes>
            <Route element={<Layout />}>
              <Route index element={<DashboardPage />} />
              <Route path="ingest" element={<IngestPage />} />
              <Route path="incidents" element={<IncidentsPage />} />
              <Route path="logs" element={<LogsPage />} />
              <Route path="rules" element={<RulesPage />} />
              <Route path="*" element={<Navigate to="/" replace />} />
            </Route>
          </Routes>
        </Suspense>
      </RouteErrorBoundary>
    </SocProvider>
  );
}
