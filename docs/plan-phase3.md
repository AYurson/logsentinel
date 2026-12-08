# Phase 3 执行计划：后端领域服务与全量 REST / SSE 业务 API（Day 6–7）

> 关联架构文档：[docs/architecture.md](./architecture.md) · 前端契约：[frontend/src/types/api.ts](../frontend/src/types/api.ts)
> 目标：交付全部领域服务（SSE 广播、实时回放器、主体-资源关系图谱、OpenAI 兼容研判+模板降级、Markdown/HTML 双格式审计报告导出）与全部 `/api/v1` REST/SSE 路由，100% 对齐 `frontend/src/types/api.ts` 字段契约。

---

## 共享契约约定

### 1. 路径解析与依赖
- `backend/app/core/config.py` 中的 `rules_dir`（默认 `./rules`）与 `datasets_dir`（默认 `../datasets/scenarios`）为相对路径；服务层须提供统一路径解析 helper（相对 `BACKEND_DIR = Path(__file__).resolve().parents[2]` 解析，确保无论从仓库根目录还是 `backend/` 目录运行 pytest/uvicorn 均能准确找到 `rules/` 与 `datasets/scenarios/`）。
- FastAPI lifespan 启动时自动执行 `init_db()` 并将 YAML 规则幂等同步入库（`preserve_user_overrides=True`）。
- 全部时间字段序列化为 ISO-8601 UTC 字符串；可空字段显式输出 `null`。

### 2. 核心服务接口契约（Task A）
- `backend/app/core/sse.py`：
  - `SSEEventBus`：内存发布订阅总线，支持 `subscribe() -> AsyncIterator[dict]`、`publish(event: str, data: dict)`、`publish_sync(event: str, data: dict)`（跨线程/同步管道安全唤醒 loop）、`format_sse(event: str, data: dict) -> str`。
  - 全局单例 `event_bus = SSEEventBus()`。
- `backend/app/services/graph_service.py`：
  - `IncidentGraphService(session: Session)`：
    - `build_graph(incident_id: str) -> IncidentGraphSchema`（返回 `incident_id, nodes, links, categories`；节点类型覆盖 `ip`, `user`, `process`, `file`, `device`；按实体去重合并计数并附带关联 `event_ids` 与 `alert_ids`）。
- `backend/app/services/analyst_service.py`：
  - `BaseAnalyst(ABC)`、`OpenAICompatibleAnalyst`（`httpx.post` 调用 `{base_url}/chat/completions`，超时取 `settings.llm_timeout`）、`TemplateAnalyst`（基于 Incident 攻击阶段、告警清单、证据行与规则 remediation 生成四段结构化中文 Markdown：事件定性与威胁等级 / 攻击与隐私侵犯链路复盘 / 潜在影响评估 / 分层处置与加固建议）。
  - `AnalystService(session: Session, settings: Settings | None = None)`：
    - `analyze_incident(incident_id: str) -> IncidentAnalysisSchema`：优先调用 `OpenAICompatibleAnalyst`，当 `not settings.llm_enabled`、超时、网络错误或非 200 响应时自动无缝降级为 `TemplateAnalyst`，写入 `incidents.analysis_source` 与 `incidents.analysis_markdown` 后返回（含 `degraded_reason`）。
- `backend/app/services/report_service.py`：
  - `ReportService(session: Session)`：
    - `export_report(fmt: Literal["markdown", "html"], batch_id: str | None = None, incident_id: str | None = None) -> tuple[str, str, str]`（返回 `(content, media_type, filename)`；使用 `jinja2` 渲染 `backend/app/templates/report.md.j2` 或 `report.html.j2`）。
- `backend/app/services/replay_service.py`：
  - `ReplayService(session_factory, registry, rules_dir, datasets_dir, event_bus)`：
    - `list_scenarios() -> list[ScenarioManifestSchema]`（读取 `datasets/scenarios/*/manifest.json`，补齐 `platform="linux"` 与 `is_baseline=(expected_incidents == 0)`）
    - `start_replay(scenario_id: str, speed: int = 5) -> ReplaySessionSchema`：创建批次，读取剧本三源日志并按事件时间戳排序，启动异步后台任务分批注入（`speed=0` 极速同步/即时完成，`speed=1/5/20` 按加速节奏推送），实时落库并经 `event_bus` 推送 `replay_progress` / `alert_created` / `incident_updated` / `replay_completed`；支持 `pause(session_id)`、`resume(session_id)`、`stop(session_id)`、`get_session(session_id)`。

### 3. API Schema 与报告模板契约（Task B）
- `backend/app/schemas/api.py`：严格对齐 `frontend/src/types/api.ts` 全部类型（`NormalizedEventSchema`, `BatchSummarySchema`, `RuleSchema`, `RuleUpdatePayload`, `AlertSchema`, `IncidentSchema`, `AttackChainStepSchema`, `EvidenceLineSchema`, `IncidentDetailSchema`, `GraphNodeSchema`, `GraphLinkSchema`, `GraphCategorySchema`, `IncidentGraphSchema`, `DashboardOverviewSchema`, `ScenarioManifestSchema`, `ReplayStartRequest`, `ReplaySessionSchema`, `IngestUploadResultSchema`, `IngestPushRequest`, `IncidentStatusUpdate`, `IncidentAnalysisSchema`, `PaginatedResponse[T]`, `SystemCapabilitiesSchema`）。
- `backend/app/templates/report.md.j2` 与 `backend/app/templates/report.html.j2`：美观清晰的中文安全与隐私审计报告模板（HTML 自包含 CSS 且支持 `@media print` 清晰打印/导出 PDF）。

### 4. REST & SSE 路由清单（Task C，全部挂在 `/api/v1`）
- `GET /dashboard/overview?batch_id=`
- `POST /ingest/upload`、`POST /ingest/push`、`GET /batches`、`DELETE /batches/{batch_id}`
- `GET /replay/scenarios`、`POST /replay/start`、`GET /replay/{session_id}`、`POST /replay/{session_id}/pause`、`POST /replay/{session_id}/resume`、`POST /replay/{session_id}/stop`
- `GET /incidents`、`GET /incidents/{incident_id}`、`GET /incidents/{incident_id}/graph`、`PATCH /incidents/{incident_id}/status`、`POST /incidents/{incident_id}/analyze`、`GET /alerts`
- `GET /logs`
- `GET /rules`、`PATCH /rules/{rule_id}`
- `GET /reports/export?format=markdown|html&batch_id=&incident_id=`
- `GET /stream/events`、`GET /system/capabilities`

---

## 分波派活安排
- **Wave 1（并行）**：Task A（`rivet` · `deepseek-flash`，领域服务层 6 文件）+ Task B（`qwen3.8-flash --thinking disabled`，Schema + 双模板 4 文件）
- **Wave 2**：Task C（`rivet` · `deepseek-flash`，8 个 API 路由模块 + `main.py` 注册）
- **Wave 3（并行）**：Task D1（`qwen3.8-flash --thinking disabled`，`test_services.py`）+ Task D2（`qwen3.8-flash --thinking disabled`，`test_api.py`）
