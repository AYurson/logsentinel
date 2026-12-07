# Phase 1 执行计划：骨架与数据（Day 1–2）

> 关联架构文档：[docs/architecture.md](./architecture.md)
> 原则：三个并行子任务的文件边界完全隔离，统一遵循本文档定义的接口契约。

---

## 共享接口契约（所有任务严格遵守）

### 1. 后端模块与符号契约（Task A 实现，Task B 测试调用）
- `backend/app/core/config.py`
  - 类 `Settings(BaseSettings)`（`pydantic_settings`），字段包含：
    - `app_name: str = "LogSentinel"`
    - `database_url: str = "sqlite:///./logsentinel.db"`
    - `rules_dir: str = "./rules"`
    - `datasets_dir: str = "../datasets/scenarios"`
    - `llm_base_url: str = "https://api.openai.com/v1"`
    - `llm_api_key: str = ""`
    - `llm_model: str = "gpt-4o-mini"`
    - `llm_timeout: int = 15`
  - 环境变量前缀 `LOGSENTINEL_`（例如 `LOGSENTINEL_DATABASE_URL`, `LOGSENTINEL_LLM_API_KEY`）。
  - 提供 `get_settings() -> Settings` 函数。
- `backend/app/core/database.py`
  - `Base = DeclarativeBase`（SQLAlchemy 2.0 风格）。
  - `create_db_engine(database_url: str)`：对于 SQLite 自动配置 `check_same_thread=False`，并在 connect 事件中执行：
    - `PRAGMA journal_mode=WAL;`
    - `PRAGMA synchronous=NORMAL;`
    - `PRAGMA foreign_keys=ON;`
  - `init_db(engine=None) -> None`：导入 `orm_models` 并执行 `Base.metadata.create_all(bind=engine)`。
  - `get_db()`：FastAPI 依赖注入生成器，yield `Session`。
- `backend/app/domain/models.py`
  - Enum 定义（均继承 `str, Enum`）：
    - `Platform`: `linux`, `android`
    - `SourceType`: `auth`, `syslog`, `auditd`, `logcat`
    - `ActionType`: `auth_failed`, `auth_success`, `privilege_escalation`, `account_change`, `process_exec`, `service_anomaly`, `file_read`, `file_write`, `device_access`, `permission_use`, `clipboard_read`, `background_data_access`, `system_event`
    - `ResourceType`: `host`, `account`, `file`, `device`, `process`, `network`, `permission`
    - `OutcomeType`: `success`, `failure`, `unknown`
    - `RiskDomain`: `security`, `privacy`, `neutral`
    - `Severity`: `info`, `low`, `medium`, `high`, `critical`
    - `IncidentStatus`: `open`, `investigating`, `confirmed`, `false_positive`, `resolved`
  - Pydantic v2 模型：`NormalizedEvent`（字段完全对齐 `docs/architecture.md` 3.1 节：`event_id`, `batch_id`, `timestamp`, `platform`, `source_type`, `host`, `actor_user`, `actor_process`, `actor_pid`, `source_ip`, `action`, `resource_type`, `resource_target`, `outcome`, `risk_domain`, `severity_hint`, `metadata`, `raw_log`, `line_number`）。
- `backend/app/repositories/orm_models.py`
  - 6 张 ORM 表（严格对齐 `docs/architecture.md` 第 6 节）：
    1. `IngestBatchORM` (`__tablename__ = "ingest_batches"`)
    2. `NormalizedEventORM` (`__tablename__ = "normalized_events"`) + 索引 `idx_events_batch_ts`, `idx_events_source_domain`
    3. `RuleORM` (`__tablename__ = "rules"`)
    4. `AlertORM` (`__tablename__ = "alerts"`) + 索引 `idx_alerts_incident_sev`
    5. `IncidentORM` (`__tablename__ = "incidents"`) + 索引 `idx_incidents_batch_status`
    6. `AlertEventORM` (`__tablename__ = "alert_events"`，复合主键 `alert_id`, `event_id`)
- `backend/app/main.py` & `backend/app/api/health.py`
  - FastAPI 实例 `app`（带 lifespan 自动调用 `init_db()`，开启 CORS 支持 `http://localhost:5173`）。
  - `GET /api/v1/health` 返回 `{"status": "ok", "app": "LogSentinel", "database": "sqlite_wal"}`。
  - 若 `backend/static/index.html` 存在，自动挂载静态前端资源（单端口演示模式预备）。

---

## 任务拆解与归属

### Task A｜后端核心骨架、领域模型与 SQLite WAL 存储（派给 `rivet` · `deepseek-flash`）
- **允许创建/修改的文件**：
  - `backend/pyproject.toml`
  - `backend/.env.example`
  - `backend/app/__init__.py`
  - `backend/app/main.py`
  - `backend/app/core/__init__.py`
  - `backend/app/core/config.py`
  - `backend/app/core/database.py`
  - `backend/app/domain/__init__.py`
  - `backend/app/domain/models.py`
  - `backend/app/repositories/__init__.py`
  - `backend/app/repositories/orm_models.py`
  - `backend/app/api/__init__.py`
  - `backend/app/api/health.py`
- **验收标准**：所有模块语法正确、符合上述契约，SQLite WAL 模式 + 6 张表 + 4 个索引建表正常，FastAPI `/api/v1/health` 正常响应。

### Task B｜仿真日志生成器、预置场景包、Android 样例、启动脚本与 Phase 1 测试（派给 `qwen` · `qwen3.8-max`）
- **允许创建/修改的文件**：
  - `datasets/__init__.py`
  - `datasets/generator.py`
  - `datasets/scenarios/**`（由 `generator.py` 生成的 3 套场景包：`scenario_intrusion_privacy`、`scenario_stealth_privacy`、`scenario_normal_baseline`，每套含 `auth.log`、`syslog`、`audit.log`、`manifest.json`）
  - `datasets/android_sample/sample_logcat.log`
  - `scripts/dev.sh`
  - `scripts/demo.sh`
  - `backend/tests/__init__.py`
  - `backend/tests/test_phase1_foundation.py`
- **验收标准**：
  - `python3 datasets/generator.py` 可一键确定性（固定 seed）生成 3 套严格符合真实 Ubuntu 格式的 Linux 日志场景（含真实 `auditd` 多行 `SYSCALL` + `CWD` + `PATH` + `PROCTITLE` 同 `serial` 记录）；
  - `datasets/android_sample/sample_logcat.log` 符合 `logcat -v threadtime` 格式，包含正常系统日志与后台静默调用 `CAMERA`/`READ_CONTACTS` 隐私权限样本；
  - `backend/tests/test_phase1_foundation.py` 覆盖配置加载、SQLite WAL 建表与 6 表存在性、`NormalizedEvent` 模型校验、`/api/v1/health` 接口测试、以及 3 套场景包与 Android 样例文件完整性验证。

### Task C｜前端深色 SOC 工程脚手架与路由骨架（派给 `codex` · `MiniMax-M4`）
- **允许创建/修改的文件**：
  - `frontend/package.json`
  - `frontend/tsconfig.json`
  - `frontend/tsconfig.app.json`
  - `frontend/tsconfig.node.json`
  - `frontend/vite.config.ts`
  - `frontend/postcss.config.js`
  - `frontend/tailwind.config.ts`
  - `frontend/index.html`
  - `frontend/src/main.tsx`
  - `frontend/src/App.tsx`
  - `frontend/src/index.css`
  - `frontend/src/types/api.ts`
  - `frontend/src/components/Layout.tsx`
  - `frontend/src/pages/PlaceholderPages.tsx`（5 个路由页面的高质感深色 SOC 占位骨架，后续 Phase 4 逐步替换为业务实现）
- **验收标准**：
  - 配置 React 18/19 + TypeScript + Vite + Tailwind CSS + React Router + ECharts + Lucide Icons，开发代理 `/api` 到 `http://127.0.0.1:8000`；
  - 深色 SOC 主题变量与排版样式严格对齐 `docs/architecture.md` 9.1 节（画布 `#090D16`、卡片 `#111827`、边框 `#1F2937`、安全红橙 `#F43F5E/#F97316`、隐私洋紫 `#A855F7/#EC4899`、等宽字体用于日志/IP/路径）；
  - 左侧固定窄导航栏（5 大页面入口）+ 顶部状态条（含实时连接状态灯与当前批次指示）视觉精致、克制专业、无模板味。
