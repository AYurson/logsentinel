import { Navigate, Route, Routes } from 'react-router-dom';
import { Layout } from './components/Layout';
import {
  DashboardPage,
  IncidentsPage,
  IngestPage,
  LogsPage,
  RulesPage,
} from './pages/PlaceholderPages';

/**
 * 路由骨架（docs/architecture.md 9.2 节五大页面）
 * Phase 4 将把各占位视图替换为业务实现，路由与 Layout 保持不变。
 */
export default function App() {
  return (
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
  );
}
