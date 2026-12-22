# LogSentinel — Linux 主机安全入侵与隐私侵犯分析平台

> 聚焦 **Linux 主机日志（`auth.log` / `syslog` / `auditd`）的行为级安全入侵与隐私侵犯分析**，支持端到端离线复现、攻击链关联可视化与双格式审计报告导出；架构层已预留 **Android 设备日志（logcat）** 契约扩展点。

## 1. 项目简介与定位

LogSentinel 是一个可 **离线一键复现** 的日志安全与隐私分析演示平台：

- **检测维度（行为级，不做正文 PII 正则扫描）**
  - 安全威胁（Security）：SSH 暴力破解、爆破后异常登录成功、sudo/su 提权、可疑反弹 Shell 与异常后台进程、持久化账号/计划任务。
  - 隐私侵犯（Privacy）：非授权读取 `/etc/shadow`、`~/.ssh/*`、浏览器凭证/Cookie、用户私有文档目录，以及静默访问摄像头 `/dev/video*`、音频采集设备等敏感资源。
- **运行约束**：Python 3.12 + FastAPI + SQLite（WAL）+ React/Vite，**无需 Docker、无需独立数据库进程**，拔网线也能完整演示。
- **二期预留**：统一归一化事件模型 `NormalizedEvent` + 插件化 `ParserRegistry`，附带极简 `AndroidLogcatParser` 契约适配器、样例 logcat 数据与单测，验证开闭原则（OCP）。

前端为深色 SOC 风格 5 页闭环：**态势总览大屏** `/` · **日志接入与剧本回放** `/ingest` · **安全与隐私事件中心** `/incidents` · **原始日志检索** `/logs` · **规则管理 Studio** `/rules`。



深色模式：

![01_态势总览.png](D:\Project_design\logsentinel\outputs\实机截图\01_态势总览.png)

浅色模式：



![12_浅色总览.png](D:\Project_design\logsentinel\outputs\实机截图\12_浅色总览.png)

## 2. 核心特性亮点

| 亮点                          | 说明                                                                                                                                                  |
|:--------------------------- |:--------------------------------------------------------------------------------------------------------------------------------------------------- |
| **三源统一归一化 + auditd 多行聚合**   | `auth.log` / `syslog` / `auditd` 经适配器模式解析为同一 `NormalizedEvent`；auditd 单次系统调用的多条同 `serial` 记录（`SYSCALL`+`CWD`+`PATH`+`PROCTITLE`）先聚合再提取，显著提升真实感与准确度。 |
| **13 条声明式 YAML 规则**         | 单条匹配（`single`）、滑动时间窗聚合（`threshold`/`sequence`）、跨日志攻击链关联（`correlation`）三类规则全部外置 YAML，服务启动幂等同步入库，支持前端在线启停与阈值微调且不惧重启。                                  |
| **事件时间确定性 + 跨日志攻击链**        | 所有窗口聚合与关联均基于日志事件自身时间戳而非墙钟时间——离线批量上传与 20 倍速实时回放产出完全一致的告警与 Kill Chain Incident（如 `SEC-001 爆破 → SEC-003 提权 → PRIV-001 窃取` 自动合并为一条 Critical 攻击链）。       |
| **无重叠杀伤链主体-资源关系图谱**         | `IncidentGraphService` 输出 ECharts Graph 可直接渲染的 `nodes/links/categories`（ip / user / process / file / device 五类节点、有向语义边），点击节点联动右侧原始日志证据高亮。           |
| **OpenAI 兼容研判 + 离线模板无缝降级**  | 可接 OpenAI / DeepSeek / Ollama；无 Key、断网、超时自动降级为同样四段结构（定性定级 / 链路复盘 / 影响评估 / 处置建议）的本地模板研判，界面以徽标明确标注来源，保障离线环境稳定可用。                                      |
| **Markdown / HTML 双格式审计报告** | `GET /api/v1/reports/export?format=markdown                                                                                                         |
| **三套高仿真场景包 + 零误报基线**        | 确定性生成器内置 `scenario_intrusion_privacy`、`scenario_stealth_privacy`、`scenario_normal_baseline`（正常运维 + 零散低频探测，断言 0 高危告警），并兼容导入真实 Ubuntu / CentOS 原生日志。  |

## 3. 快速启动

### 前置条件

- **Python 3.12+**（后端虚拟环境位于 `backend/.venv`）
- **Node.js 18+**（仅构建/开发前端需要）
- **不需要** Docker、数据库服务或任何外部中间件。

```bash
# 首次准备依赖（一次性）
cd backend && python3.12 -m venv .venv && ./.venv/bin/pip install -e ".[dev]" && cd ..
cd frontend && npm install && cd ..
```

### 开发模式（前后端分离热更新）

```bash
./scripts/dev.sh
# backend  -> http://127.0.0.1:8000 (API 文档 /docs)
# frontend -> http://localhost:5173
```

### 单端口离线运行（推荐）

```bash
./scripts/demo.sh
# 构建前端 -> 产物发布到 backend/static/ -> uvicorn 监听 0.0.0.0:8000
```

浏览器访问 **http://localhost:8000** 即可——FastAPI 检测到 `backend/static/index.html` 后自动挂载 SPA（含 React Router 刷新回退），单端口同时提供 API + SSE + 前端，30 秒内完成冷启动。

## 4. 可选 LLM 研判配置

在 `backend/.env`（参考 `backend/.env.example`）或环境变量中配置，兼容任意 OpenAI Chat Completions 协议服务（OpenAI、DeepSeek、硅基流动、本地 Ollama `http://localhost:11434/v1` 等）：

```env
LOGSENTINEL_LLM_BASE_URL=https://api.openai.com/v1
LOGSENTINEL_LLM_API_KEY=            # 留空即自动离线降级为模板研判
LOGSENTINEL_LLM_MODEL=gpt-4o-mini
LOGSENTINEL_LLM_TIMEOUT=15
```

- `API_KEY` 为空、网络不可达、HTTP 非 200 或超过 `TIMEOUT` 秒 → 自动切换 `TemplateAnalyst`，返回 `analysis_source: "template_fallback"`。
- 凭据只在本机读取，`GET /api/v1/system/capabilities` 仅暴露脱敏的连接状态与模型名，**绝不回传 API Key**。
- **不配置任何 LLM 参数也能完整运行全流程。**

## 4.1 MCP 连接（供外部 Agent 读取审计与提交修复方案）

平台内置零额外依赖的 **Model Context Protocol (MCP)** 服务，支持两种接入方式（可在前端 **`MCP 连接`** `/mcp-connect` 页面启停、生成可选 Bearer 令牌、测试握手并复制客户端配置）：

- **Streamable HTTP**：`http://127.0.0.1:8000/mcp`（单端口与开发代理均已挂载，支持可选 `Authorization: Bearer <token>`）。
- **Stdio**：`logsentinel-mcp` 或 `backend/.venv/bin/python -m app.mcp.stdio`（共享同一 SQLite WAL 数据库）。

常用工具：`get_audit_overview`、`list_batches`、`list_incidents`、`get_incident_audit`、`get_audit_report`、`search_logs`、`trigger_incident_analysis`、`submit_remediation_plan`、`update_incident_status`。外部 Agent 通过 `submit_remediation_plan` 回写的修复建议会持久化到事件详情及导出的 Markdown / HTML 审计报告中。

## 5. 快速演示流程

| 时间点           | 操作                                                  | 演示要点                                                                                                                                               |
|:------------- |:--------------------------------------------------- |:-------------------------------------------------------------------------------------------------------------------------------------------------- |
| **0:00–0:20** | 终端执行 `./scripts/demo.sh`，打开 http://localhost:8000   | 零依赖离线一键启动：SQLite WAL、免 Docker、免数据库、单端口托管。                                                                                                          |
| **0:20–0:50** | 「日志接入与回放」页选 `scenario_intrusion_privacy`，倍速 5x 一键回放 | 三源日志按事件时间实时注入，SSE 推送进度、告警与攻击链更新。                                                                                                                   |
| **0:50–1:20** | 切到「态势总览大屏」                                          | KPI 评分随回放跳动、安全/隐私双色趋势曲线、Top 攻击源 IP 与 Top 受访敏感资源、实时告警滚动流。                                                                                           |
| **1:20–2:00** | 「事件中心」点开唯一 Critical Incident                        | ① 跨三源攻击链时间线（爆破→提权→窃取）；② ECharts 主体-资源关系图谱，点击 `python3` 节点右侧同步高亮原始 auditd 证据行；③ 点「一键研判」展示离线模板四段结构化结论（徽标注明本地兜底）；④ 点「导出报告」下载 Markdown 与 HTML 双格式审计报告。 |
| **2:00–2:20** | 回放 `scenario_normal_baseline`                       | 正常运维基线 + 零散低频探测触发 **0 条告警、0 条攻击链**，验证低误报控制能力。                                                                                                      |
| **2:20–2:40** | 演示 Android logcat 一键推送                              | 按「日志接入」页 curl 示例把 `datasets/android_sample/sample_logcat.log` POST 到 `/api/v1/ingest/push`，命中 `ANDR-001` 隐私告警——不改一行引擎代码即接入新平台，验证 OCP 扩展性。          |
| **2:40–3:00** | 「规则管理 Studio」把 `SEC-001` 阈值 5→8 并即时保存               | 声明式 YAML 规则在线启停与调参即刻生效；更多分层与设计模式说明见 `docs/architecture.md`。                                                                                        |

补充场景：回放 `scenario_stealth_privacy` 可查看纯隐私侵犯链（异常 cron 拉起 `media-syncd` → 窃取 Chrome 凭证 → 访问 `/dev/video0` 摄像头）。

## 6. 测试与质量验收

```bash
# 后端全量 pytest（解析单测 / Android 契约 / 规则引擎 / 场景端到端 / API / Phase 5 验收回归）
backend/.venv/bin/pytest -v

# 前端类型检查 + 生产构建
cd frontend && npm run build
```

关键质量门禁（均由自动化测试断言）：

- 三套场景命中规则集与 manifest 预期 **恰好一致**；正常基线 **0 误报**；
- 流式分块评估与批量评估产出 **完全相同**（事件时间确定性）；
- 单端口 SPA 托管、刷新回退、API 404 JSON、报告双格式非空、SSE 心跳长连接存活——见 `backend/tests/test_demo_e2e.py`。

## 7. 文档索引

| 文档                                                                                     | 内容                                            |
|:-------------------------------------------------------------------------------------- |:--------------------------------------------- |
| [idea.md](./idea.md)                                                                   | 项目规格说明：定位、输入范围、能力清单、页面设计与交付红线                 |
| [docs/architecture.md](./docs/architecture.md)                                         | 完整架构设计：分层图、领域模型、YAML 规则规范、数据库 E-R、API 契约、降级策略 |
| [docs/decisions-logsentinel.md](./docs/decisions-logsentinel.md)                       | 需求访谈与关键技术决策记录                                 |
| [docs/plan-phase1.md](./docs/plan-phase1.md) – [plan-phase4.md](./docs/plan-phase4.md) | 各阶段实施计划                                       |

## 8. 目录结构速览

```text
logsentinel/
├── README.md                  # 本文档：一键启动 + 快速演示流程
├── idea.md / docs/            # 规格说明与架构、决策文档
├── datasets/                  # 确定性日志生成器、3 套场景包、Android 样例
├── scripts/dev.sh|demo.sh     # 开发双端口 / 单端口离线运行
├── backend/
│   ├── rules/*.yaml           # 13 条声明式检测规则
│   ├── app/                   # api / engine / parsers / repositories / services
│   ├── static/                # demo.sh 构建产物（SPA 单端口托管）
│   └── tests/                 # pytest 全层级测试（含 test_demo_e2e.py）
└── frontend/                  # React + TS + Vite + Tailwind 深色 SOC 五页
```
