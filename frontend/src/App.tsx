import { Component, Suspense, lazy } from 'react';
import type { ErrorInfo, ReactNode } from 'react';
import { AlertTriangle, RotateCcw } from 'lucide-react';
import { Navigate, Route, Routes } from 'react-router-dom';
import { Layout } from './components/Layout';
import { EmptyState } from './components/ui/EmptyState';
import { SocProvider } from './context/SocContext';
import { ThemeProvider } from './context/ThemeContext';

const DashboardPage = lazy(() =>
  import('./pages/DashboardPage').then((m) => ({ default: m.DashboardPage })),
);
const AnalyticsPage = lazy(() =>
  import('./pages/AnalyticsPage').then((m) => ({ default: m.AnalyticsPage })),
);
const IngestPage = lazy(() => import('./pages/IngestPage').then((m) => ({ default: m.IngestPage })));
const ApiIngestPage = lazy(() =>
  import('./pages/ApiIngestPage').then((m) => ({ default: m.ApiIngestPage })),
);
const McpConnectPage = lazy(() =>
  import('./pages/McpConnectPage').then((m) => ({ default: m.McpConnectPage })),
);
const BatchesPage = lazy(() =>
  import('./pages/BatchesPage').then((m) => ({ default: m.BatchesPage })),
);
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
    <div className="panel px-4 py-8 text-center font-mono text-[12px] text-ink-faint" role="status">
      正在加载视图…
    </div>
  );
}

/**
 * LogSentinel 主路由树（一页一焦点，路由级懒加载拆包）。
 */
export default function App() {
  return (
    <ThemeProvider>
      <SocProvider>
        <RouteErrorBoundary>
          <Suspense fallback={<RouteFallback />}>
            <Routes>
              <Route element={<Layout />}>
                <Route index element={<DashboardPage />} />
                <Route path="analytics" element={<AnalyticsPage />} />
                <Route path="incidents" element={<IncidentsPage />} />
                <Route path="ingest" element={<IngestPage />} />
                <Route path="api-ingest" element={<ApiIngestPage />} />
                <Route path="mcp-connect" element={<McpConnectPage />} />
                <Route path="batches" element={<BatchesPage />} />
                <Route path="logs" element={<LogsPage />} />
                <Route path="rules" element={<RulesPage />} />
                <Route path="*" element={<Navigate to="/" replace />} />
              </Route>
            </Routes>
          </Suspense>
        </RouteErrorBoundary>
      </SocProvider>
    </ThemeProvider>
  );
}
