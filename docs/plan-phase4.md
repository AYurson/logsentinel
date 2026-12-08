# Phase 4 执行计划：前端 5 页深色 SOC 核心闭环（Day 8–11）

> 关联架构文档：[docs/architecture.md](./architecture.md) · 前端类型契约：[frontend/src/types/api.ts](../frontend/src/types/api.ts)
> 派活约束：依据 `~/.agents/team.md`，所有前端页面与组件一律派发 `codex`（`MiniMax-M4`），严禁派给 `qwen`；后续 Phase 5 将由 Antigravity 中的 **Claude Opus 5.5** 截图打分验收，全站坚持克制专业的深色 SOC 视觉规范（拒绝廉价发光渐变、模板化空洞卡片与低对比度排版）。

---

## 视觉与工程硬性约定

1. **色彩与排版**：沿用 `frontend/tailwind.config.ts` 与 `frontend/src/index.css` 中已定义的令牌与组件类（`.panel`, `.panel-head`, `.panel-title`, `.panel-note`, `.eyebrow`, `.mono`, `.chip`, `.btn`, `.btn-primary`, `.field`, `.code-block`, `.table-head`, `.table-cell`）：
   - 画布 `#090D16` (`bg-canvas`)，表面 `#111827` (`bg-surface`)，抬升层 `#162033` (`bg-surface-raised`)，精细边框 `1px solid #1F2937` (`border-line`)
   - 双风险域语义色：安全威胁 Security (`#F43F5E` / `#F97316`) vs 隐私侵犯 Privacy (`#A855F7` / `#EC4899`)，正常基线 (`#10B981`)，信息操作 (`#38BDF8`)，中危告警 (`#F59E0B`)
   - 技术字段（时间戳、IP、PID、文件路径、规则 ID、批次 ID、原始日志）统一使用 `.mono`（等宽 + `tabular-nums`）。
2. **禁止项**：
   - 不在组件里硬编码假数据冒充后端数据；所有页面真实请求 `/api/v1/*`，无数据时呈现清晰有用的空态引导（如引导去 `/ingest` 启动剧本回放或一键演示）。
   - 不引入额外未安装在 `frontend/package.json` 中的 npm 包（仅使用已安装的 `react`, `react-dom`, `react-router-dom`, `echarts`, `lucide-react`, `tailwindcss`）。

---

## 共享接口契约（Wave 1 输出，Wave 2 消费）

### 1. `frontend/src/api/client.ts`
导出清晰的类型安全函数（统一前缀 `/api/v1`，错误时抛出含 `detail` 信息的 `ApiRequestError`）：
- `getHealth()`
- `getCapabilities()`
- `getDashboardOverview(batchId?: string | null)`
- `listBatches()` / `deleteBatch(batchId: string)`
- `uploadLogs(files: File[], options?: { sourceType?: string; batchName?: string; platform?: Platform })`
- `pushLogs(payload: IngestPushRequest)`
- `listScenarios()` / `startReplay(payload: ReplayStartRequest)` / `getReplaySession(sessionId: string)` / `pauseReplay(sessionId: string)` / `resumeReplay(sessionId: string)` / `stopReplay(sessionId: string)`
- `listIncidents(query?: IncidentQuery)` / `getIncidentDetail(incidentId: string)` / `getIncidentGraph(incidentId: string)` / `updateIncidentStatus(incidentId: string, payload: IncidentStatusUpdate)` / `analyzeIncident(incidentId: string)`
- `listAlerts(query?: AlertQuery)`
- `searchLogs(query: LogQuery)`
- `listRules()` / `updateRule(ruleId: string, payload: RuleUpdatePayload)`
- `getReportExportUrl(query: ReportExportQuery): string`
- `subscribeSSE(handlers: { onOpen?: () => void; onError?: () => void; onEvent: (ev: SSEEvent) => void }): () => void`

### 2. `frontend/src/context/SocContext.tsx`
导出 `SocProvider` 与 `useSoc()` Hook，提供：
- `selectedBatchId: string | null` 与 `setSelectedBatchId(id: string | null)`
- `batches: BatchSummary[]`、`batchesLoading: boolean`、`refreshBatches: () => Promise<void>`
- `capabilities: SystemCapabilities | null`
- `streamStatus: 'connecting' | 'live' | 'unavailable'`
- `activeReplay: ReplaySession | null`、`setActiveReplay`、`replayProgress: ReplayProgress | null`
- `liveAlerts: Alert[]`（最多保留 40 条最新 SSE 实时告警）
- `dataVersion: number`（每当 SSE 收到 `alert_created` / `incident_updated` / `replay_completed` 或手动触发 `bumpDataVersion()` 时递增，各页面据此平滑刷新数据）
- `bumpDataVersion: () => void`
- `startScenarioReplay: (scenarioId: string, speed?: ReplaySpeed) => Promise<ReplaySession>`（供大屏一键演示与回放页复用）

### 3. `frontend/src/components/soc/` 通用组件
- `Badges.tsx`：`SeverityBadge`, `RiskDomainBadge`, `IncidentStatusBadge`, `SourceTypeBadge`, `StageBadge`
- `EChartBox.tsx`：`EChartBox({ option, height, className, onChartReady, onClick })`（自带 `ResizeObserver`、自动清理 `dispose()`）
- `AttackTimeline.tsx`：`AttackTimeline({ steps, activeAlertId, onSelectAlert })`
- `IncidentGraphView.tsx`：`IncidentGraphView({ graph, loading, selectedNodeId, onSelectNode })`
- `MarkdownPanel.tsx`：`MarkdownPanel({ markdown, className })`

---

## 分波派活安排（全员 `codex` · `MiniMax-M4`）

### Wave 1（并行 2 路）
- **Task A**：`frontend/src/api/client.ts`、`frontend/src/context/SocContext.tsx`、`frontend/src/components/Layout.tsx`
- **Task B**：`frontend/src/components/soc/{Badges,EChartBox,AttackTimeline,IncidentGraphView,MarkdownPanel}.tsx`

### Wave 2（Wave 1 通过 `tsc` 后并行 3 路）
- **Task C**：`frontend/src/pages/DashboardPage.tsx`、`frontend/src/pages/IngestPage.tsx`
- **Task D**：`frontend/src/pages/IncidentsPage.tsx`
- **Task E**：`frontend/src/pages/LogsPage.tsx`、`frontend/src/pages/RulesPage.tsx`

### 收尾与集成（主 Agent）
- 更新 `frontend/src/App.tsx` 挂载 `SocProvider` 与 5 个真实页面，移除占位文件 `PlaceholderPages.tsx`；
- 执行 `npm run build`（`tsc --noEmit` + `vite build`）；
- 运行单端口演示构建验证与实测全链路接口联通性。
