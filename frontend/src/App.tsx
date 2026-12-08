import { Navigate, Route, Routes } from 'react-router-dom';
import { Layout } from './components/Layout';
import { SocProvider } from './context/SocContext';
import { DashboardPage } from './pages/DashboardPage';
import { IncidentsPage } from './pages/IncidentsPage';
import { IngestPage } from './pages/IngestPage';
import { LogsPage } from './pages/LogsPage';
import { RulesPage } from './pages/RulesPage';

/**
 * LogSentinel 主路由树（docs/architecture.md 9.2 节五大页面）
 * 统一包裹在 SocProvider 中，共享全局批次、实时 SSE 流、回放状态与系统能力信息。
 */
export default function App() {
  return (
    <SocProvider>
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
    </SocProvider>
  );
}
