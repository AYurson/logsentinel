# LogSentinel 系统架构设计文档

> **版本**：v1.0
> **最后更新**：2026-12-07
> **项目周期**：14 Days（单人独立交付）
> **关联文档**：[项目规格说明 (idea.md)](../idea.md) · [决策记录 (decisions-logsentinel.md)](./decisions-logsentinel.md)

---

## 1. 设计目标与架构原则

LogSentinel 面向软件工程课程结课答辩场景，聚焦 **Linux 主机日志（`auth.log` / `syslog` / `auditd`）的行为级安全入侵与隐私侵犯分析**，并为二期 **Android 设备日志** 预留代码级扩展点。系统设计遵循以下五大工程原则：

1. **零运维一键复现**：不引入 Docker、Kafka、Elasticsearch 或独立数据库进程；采用 Python 3.12 + FastAPI + SQLite（WAL）+ React/Vite 静态托管方案，离线环境单命令启动。
2. **代码内高内聚低耦合**：部署形态极简，但代码内严格分层（API → Service → Pipeline/Engine → Repository），通过适配器、策略、管道、仓储与发布订阅模式体现软件工程可维护性。
3. **事件时间确定性（Event-Time Determinism）**：所有时间窗聚合与跨日志关联均基于**日志事件自身时间戳**计算而非系统墙钟时间，保证「离线批量上传」与「20 倍速实时回放」产生完全一致的告警与攻击链。
4. **平台无关的统一行为语义**：一期 Linux 与二期 Android 统一抽象为「主体（Actor）→ 动作（Action）→ 目标资源（Resource）→ 风险域（Security / Privacy）」模型，保证开闭原则（OCP）落到实处。
5. **离线优先、AI 优雅降级**：规则检测 100% 离线确定性执行；OpenAI 兼容 LLM 研判作为可插拔增强模块，无 Key 或断网时无缝退化为结构化模板研判，零答辩翻车风险。

---

## 2. 系统总体架构

### 2.1 分层架构图

```mermaid
flowchart TB
    subgraph Client["前端表现层 (React + TypeScript + Tailwind Dark SOC + ECharts)"]
        UI_Dash["态势总览大屏"]
        UI_Ingest["日志接入与剧本回放"]
        UI_Incident["事件中心: 攻击链时间线 + 关系图谱"]
        UI_Explorer["原始日志检索"]
        UI_Rules["规则管理 Studio"]
    end

    subgraph Sources["日志输入源"]
        S_Upload["离线日志文件上传"]
        S_Replay["内置场景实时回放器"]
        S_Push["HTTP 标准上报接口"]
        S_Android["二期预留: Android logcat 样例"]
    end

    subgraph Backend["后端服务层 (FastAPI + Python 3.12)"]
        API["REST API + SSE 实时推送层"]

        subgraph Pipeline["核心分析管道 (Ingestion & Analysis Pipeline)"]
            Registry["ParserRegistry 插件注册表"]
            P_Auth["AuthLogParser"]
            P_Syslog["SyslogParser"]
            P_Audit["AuditdParser"]
            P_Android["AndroidLogcatParser (契约适配器)"]

            RuleEngine["YAML 规则引擎: 单条 + 滑动窗口"]
            Correlator["跨日志关联引擎: Kill Chain Incident"]
        end

        subgraph Services["领域服务层"]
            GraphSvc["关系图谱构建服务"]
            AnalystSvc["研判服务: OpenAI兼容 / 模板降级"]
            ReportSvc["审计报告导出: Markdown / HTML"]
            EventBus["内存 EventBus (asyncio SSE 广播)"]
        end

        Repo["Repository 数据访问层 (SQLAlchemy)"]
    end

    subgraph Storage["本地存储与配置"]
        DB[("SQLite WAL 数据库")]
        YAML["rules/*.yaml 检测规则集"]
        Datasets["datasets/scenarios 仿真剧本包"]
    end

    UI_Dash & UI_Ingest & UI_Incident & UI_Explorer & UI_Rules <-->|"HTTP JSON / SSE"| API
    S_Upload & S_Replay & S_Push & S_Android --> API
    Datasets --> S_Replay

    API --> Registry
    Registry --> P_Auth & P_Syslog & P_Audit & P_Android
    P_Auth & P_Syslog & P_Audit & P_Android -->|"NormalizedEvent"| RuleEngine
    YAML --> RuleEngine
    RuleEngine -->|"Alert"| Correlator
    Correlator -->|"Incident"| EventBus
    EventBus -->|"SSE 实时推送"| API

    RuleEngine & Correlator --> Repo
    GraphSvc & AnalystSvc & ReportSvc --> Repo
    Repo --> DB
```

### 2.2 关键设计模式应用（软工答辩核心亮点）

| 设计模式 | 落地模块 | 解决的工程问题 |
| :--- | :--- | :--- |
| **Adapter + Strategy（适配器与策略模式）** | `BaseLogParser` 与 `ParserRegistry` | 将不同格式、不同平台的日志统一适配为 `NormalizedEvent`；新增 Android 或 Nginx 解析器无需修改核心分析管道（符合 OCP）。 |
| **Chain / Pipeline（管道过滤器模式）** | `IngestionPipeline` | 将「解析 → 归一化 → 单条规则 → 窗口聚合 → 跨源关联 → 持久化 → 实时推送」解耦为清晰阶段，便于独立单测。 |
| **Strategy + Fallback（策略与降级模式）** | `BaseAnalyst`（`OpenAICompatibleAnalyst` / `TemplateAnalyst`） | 隔离外部大模型接口不确定性，无 Key、超时或离线时自动切换为结构化模板研判。 |
| **Repository（仓储模式）** | `EventRepository` / `AlertRepository` / `IncidentRepository` | 隔离 SQLAlchemy 与业务逻辑，当前使用 SQLite，未来迁移 PostgreSQL 仅改连接层。 |
| **Observer / Pub-Sub（发布订阅模式）** | `SSEEventBus` | 解耦日志分析管道与前端实时连接，支持大屏、回放页多端同时订阅告警事件。 |

---

## 3. 核心领域模型与二期 Android 扩展设计

### 3.1 统一归一化事件模型（`NormalizedEvent`）

无论一期 Linux 日志还是二期 Android 日志，经过解析器后都归一化为同一结构，确保规则引擎、关联引擎、图谱和前端检索完全平台无关：

| 字段 | 类型 | 说明 | Linux 示例 | Android 二期示例 |
| :--- | :--- | :--- | :--- | :--- |
| `event_id` | `str` (UUID) | 事件唯一标识 | `evt_...` | `evt_...` |
| `batch_id` | `str` | 所属导入/回放批次 ID | `batch_...` | `batch_...` |
| `timestamp` | `datetime` (UTC) | 日志原始事件时间 | `2026-12-01T02:14:09Z` | `2026-12-01T03:05:11Z` |
| `platform` | `enum` | `linux` \| `android` | `linux` | `android` |
| `source_type` | `enum` | `auth` \| `syslog` \| `auditd` \| `logcat` | `auditd` | `logcat` |
| `host` | `str` | 主机名或设备标识 | `prod-web-01` | `pixel-7-emu` |
| `actor_user` | `str \| None` | 触发用户 / UID | `alice` / `root` | `u0_a182` |
| `actor_process` | `str \| None` | 进程名或 Android 包名 | `cat` / `sshd` / `python3` | `com.shadow.flashlight` |
| `actor_pid` | `int \| None` | 进程号 | `4821` | `9124` |
| `source_ip` | `str \| None` | 来源 IP（网络类事件） | `185.220.101.45` | `None` |
| `action` | `enum` | 标准化行为动词（见下表） | `file_read` | `permission_use` |
| `resource_type` | `enum` | `account` \| `file` \| `device` \| `process` \| `network` \| `permission` | `file` | `permission` |
| `resource_target` | `str \| None` | 被操作目标路径/对象 | `/home/alice/.ssh/id_rsa` | `android.permission.CAMERA` |
| `outcome` | `enum` | `success` \| `failure` \| `unknown` | `success` | `success` |
| `risk_domain` | `enum` | `security` \| `privacy` \| `neutral` | `privacy` | `privacy` |
| `metadata` | `dict` | 解析出的扩展字段（如 `command`、`syscall`、`tty`、`port`） | `{"syscall": "openat"}` | `{"foreground": false}` |
| `raw_log` | `str` | 原始日志文本（支持证据高亮） | `type=SYSCALL ...` | `12-01 03:05:11.120 ...` |
| `line_number` | `int` | 原始文件行号 | `142` | `18` |

**标准化行为动词（`action` 枚举）**：
- 认证与提权：`auth_failed`、`auth_success`、`privilege_escalation`、`account_change`
- 进程与执行：`process_exec`、`service_anomaly`
- 文件与隐私资源：`file_read`、`file_write`、`device_access`（摄像头/麦克风等）
- 二期 Android 扩展动词：`permission_use`、`clipboard_read`、`background_data_access`

### 3.2 插件化解析器与 Android 扩展类图

```mermaid
classDiagram
    class BaseLogParser {
        <<abstract>>
        +str platform
        +str source_type
        +can_parse(sample_lines) float
        +parse_lines(lines, context) list~NormalizedEvent~
    }

    class AuthLogParser {
        +can_parse(sample_lines) float
        +parse_lines(lines, context) list~NormalizedEvent~
    }

    class SyslogParser {
        +can_parse(sample_lines) float
        +parse_lines(lines, context) list~NormalizedEvent~
    }

    class AuditdParser {
        -group_by_serial(lines) dict
        +can_parse(sample_lines) float
        +parse_lines(lines, context) list~NormalizedEvent~
    }

    class AndroidLogcatParser {
        +can_parse(sample_lines) float
        +parse_lines(lines, context) list~NormalizedEvent~
    }

    class ParserRegistry {
        -dict _parsers
        +register(parser) void
        +get(source_type) BaseLogParser
        +detect_and_get(sample_lines) BaseLogParser
        +list_capabilities() list~dict~
    }

    BaseLogParser <|-- AuthLogParser
    BaseLogParser <|-- SyslogParser
    BaseLogParser <|-- AuditdParser
    BaseLogParser <|-- AndroidLogcatParser
    ParserRegistry o-- BaseLogParser : manages
```

### 3.3 各解析器核心解析要点

1. **`AuthLogParser`（`auth.log`）**：
   - 解析 Debian/Ubuntu/CentOS 经典 syslog 时间格式（支持 RFC3164 `Dec  1 02:14:09` 与 ISO8601 `2026-12-01T02:14:09+08:00`）。
   - 提取 `sshd` 登录失败（含 `Failed password` / `Invalid user`）、登录成功（`Accepted password` / `Accepted publickey`）、`sudo` 命令提权（提取 `actor_user`、`target_user`、`COMMAND`）、`su` 切换与 `useradd`/`usermod`。
2. **`SyslogParser`（`syslog`）**：
   - 提取 `CRON` 异常计划任务、可疑反向 Shell/下载执行命令（如 `bash -i`、`nc -e`、`curl | sh`、`python3 -c`）、异常守护进程拉起与内核/udev 敏感设备访问提示。
3. **`AuditdParser`（`audit.log`）**：
   - 真实 Linux `auditd` 单次系统调用通常输出多条共享 `msg=audit(epoch.ms:serial)` 的记录（如 `SYSCALL` + `CWD` + `PATH` + `PROCTITLE`）。
   - 解析器先按 `serial` 聚合同一组审计记录，再提取 `exe`/`comm`（进程）、`auid`/`uid`（真实/有效用户）、`syscall`（如 `openat`/`execve`）、`name`（目标路径，如 `/etc/shadow`、`/home/*/.ssh/id_rsa`、`/dev/video0`），显著提升真实感与准确度。
4. **`AndroidLogcatParser`（二期预留契约适配器）**：
   - 解析标准 `logcat -v threadtime` 格式（`MM-DD HH:MM:SS.mmm PID TID LEVEL TAG: message`）。
   - 识别典型隐私权限调用日志（如 `AppOps`/`PermissionManager` 记录的后台访问 `CAMERA`、`READ_CONTACTS`、`ACCESS_FINE_LOCATION`），映射为 `platform="android", source_type="logcat", action="permission_use", risk_domain="privacy"`。
   - 通过 `tests/test_android_contract.py` 自动化验证：不改动任何引擎和存储代码，仅通过该 Parser + 1 条示例 YAML 规则即可产出合法 `Alert`。

---

## 4. 三阶段检测引擎与跨日志关联设计

### 4.1 声明式 YAML 规则规范

规则存放在 `backend/rules/` 目录（按领域拆分为 `linux_security.yaml`、`linux_privacy.yaml`、`correlations.yaml` 及预留 `android_contract.yaml`），服务启动时加载并同步至数据库 `rules` 表，支持在前端在线启停和微调参数（如阈值、时间窗）。

**示例 1：单条隐私侵犯规则（`type: single`）**
```yaml
id: PRIV-001
name: 非授权读取用户 SSH 私钥或凭证文件
enabled: true
platform: linux
risk_domain: privacy
severity: critical
stage: privacy_collection
type: single
match:
  source_type: auditd
  action: file_read
  outcome: success
  resource_target_glob:
    - "/home/*/.ssh/id_*"
    - "/home/*/.mozilla/firefox/*/logins.json"
    - "/home/*/.config/google-chrome/*/Login Data"
  exclude_actor_process:
    - "sshd"
    - "ssh-agent"
description: "检测到进程 {{actor_process}} (用户 {{actor_user}}) 读取用户高敏凭证文件 {{resource_target}}。"
remediation:
  - "立即核查进程 {{actor_process}} (PID: {{actor_pid}}) 的合法性与父进程链"
  - "轮换受影响的 SSH 密钥及已保存账号密码"
```

**示例 2：滑动时间窗聚合规则（`type: threshold`）**
```yaml
id: SEC-001
name: SSH 密码暴力破解攻击
enabled: true
platform: linux
risk_domain: security
severity: high
stage: initial_access
type: threshold
match:
  source_type: auth
  action: auth_failed
group_by: ["host", "source_ip"]
window_seconds: 300
threshold: 5
cooldown_seconds: 300
description: "来源 IP {{source_ip}} 在 {{window_seconds}} 秒内对主机 {{host}} 发起 {{count}} 次 SSH 登录失败尝试。"
remediation:
  - "临时封禁攻击源 IP {{source_ip}}（iptables / fail2ban）"
  - "禁用 SSH 密码登录并强制使用密钥认证"
```

**示例 3：跨日志攻击链关联规则（`type: correlation`）**
```yaml
id: CORR-001
name: 入侵提权至隐私数据窃取完整攻击链
enabled: true
platform: linux
risk_domain: privacy
severity: critical
type: correlation
window_seconds: 1800
group_by_entity: ["host"]
link_keys: ["source_ip", "actor_user", "actor_process"]
sequence_rules:
  - rule_ids: ["SEC-001", "SEC-002"]   # 阶段1: 爆破或异常登录
  - rule_ids: ["SEC-003", "SEC-004"]   # 阶段2: 提权或异常命令执行
  - rule_ids: ["PRIV-001", "PRIV-002", "PRIV-003"] # 阶段3: 敏感/隐私资源读取
min_stages_matched: 2
summary_template: "主机 {{host}} 发生多阶段安全入侵并触发隐私资源访问，涉及 {{stage_count}} 个攻击阶段、{{alert_count}} 条告警。"
```

### 4.2 内置一期核心规则清单（10~12 条高信噪比规则）

| 规则 ID | 领域 | 级别 | 类型 | 检测场景 | 日志源 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `SEC-001` | Security | High | Threshold | SSH 密码暴力破解（5 分钟 ≥ 5 次失败） | `auth.log` |
| `SEC-002` | Security | Critical | Correlation/Window | 暴力破解后 SSH 登录成功（同一 IP 先爆破后成功） | `auth.log` |
| `SEC-003` | Security | High | Single | 高危 `sudo` 提权执行敏感命令（`cat /etc/shadow`、`chmod`、`bash`） | `auth.log` |
| `SEC-004` | Security | Critical | Single | 可疑反弹 Shell / 无文件下载执行（`nc -e`、`bash -i`、`curl \| sh`） | `syslog` / `auditd` |
| `SEC-005` | Security | Medium | Single | 异常新增特权账号或修改 `sudoers` / 持久化定时任务 | `auth.log` / `syslog` |
| `PRIV-001` | Privacy | Critical | Single | 读取用户 SSH 私钥或浏览器密码库/Cookie | `auditd` |
| `PRIV-002` | Privacy | Critical | Single | 非授权进程读取 `/etc/shadow` 凭证文件 | `auditd` |
| `PRIV-003` | Privacy | High | Single | 后台进程静默访问摄像头 `/dev/video*` 或音频采集设备 `/dev/snd/*` | `auditd` / `syslog` |
| `PRIV-004` | Privacy | High | Threshold | 短时间批量遍历读取用户私有文档目录（`/home/*/Documents/*`，60s ≥ 5 次） | `auditd` |
| `PRIV-005` | Privacy | Medium | Single | 非交互时间（00:00-06:00）访问用户隐私目录或压缩打包数据 | `auditd` / `syslog` |
| `CORR-001` | Security+Privacy | Critical | Correlation | SSH 爆破/登录 → 提权/恶意执行 → 敏感隐私文件窃取 | 跨三源 |
| `CORR-002` | Privacy | Critical | Correlation | 异常后台进程启动 → 窃取用户凭证 + 访问摄像头设备 | `syslog` + `auditd` |
| `ANDR-001` | Privacy | High | Single | （二期契约演示）Android 后台静默调用摄像头/通讯录权限 | `logcat` |

### 4.3 主体-资源关系图谱（Incident Graph）构建规则

针对每个 `Incident`（或批次全局视图），`IncidentGraphService` 提取关联事件中的实体与关系，输出 ECharts `graph` 组件可直接渲染的 JSON：

- **节点类型（`category`）**：
  - `ip`（攻击源 IP，红色边框）
  - `user`（Linux 账号，蓝色/琥珀色）
  - `process`（执行进程，橙色）
  - `file`（敏感/隐私文件，紫色）
  - `device`（隐私硬件设备如 `/dev/video0`，紫红色）
- **有向边（`links`）**：
  - `IP --[SSH 爆破 / 登录成功]--> User`
  - `User --[sudo 提权 / 启动]--> Process`
  - `Process --[越权读取 / 设备访问]--> File / Device`
- **交互能力**：点击图谱任意节点或边，右侧抽屉同步高亮对应的原始日志行与命中的规则卡片。

---

## 5. 实时回放与端到端分析时序

```mermaid
sequenceDiagram
    actor User as 演示用户 (浏览器)
    participant FE as React 前端
    participant API as FastAPI 路由层
    participant Replay as ReplayService
    participant Pipe as IngestionPipeline
    participant DB as SQLite WAL
    participant Bus as SSEEventBus

    User->>FE: 选择剧本并点击「开始回放 (5x)」
    FE->>API: GET /api/v1/stream/events (建立 SSE 长连接)
    FE->>API: POST /api/v1/replay/start {scenario_id, speed: 5}
    API->>Replay: 创建批次 batch_id 并启动异步回放任务
    API-->>FE: 200 OK {batch_id, total_lines}

    loop 按事件时间间隔 / speed 逐批推送日志
        Replay->>Pipe: ingest_lines(batch_id, source_type, chunk)
        Pipe->>Pipe: ParserRegistry 解析 -> NormalizedEvent
        Pipe->>DB: 批量写入 normalized_events
        Pipe->>Pipe: YAML 单条 + 时间窗规则评估 -> Alerts
        Pipe->>Pipe: 跨源攻击链关联 -> 创建/更新 Incident
        Pipe->>DB: 写入 alerts / incidents / alert_events
        Pipe->>Bus: publish("event_stats" / "alert_created" / "incident_updated")
        Bus-->>FE: SSE 推送实时增量消息
        FE->>FE: 大屏指标、趋势图与告警滚动条动态刷新
    end

    Replay->>Bus: publish("replay_completed", summary)
    Bus-->>FE: SSE 通知回放结束
    User->>FE: 点击高危 Incident 查看攻击链与关系图谱
    FE->>API: POST /api/v1/incidents/{id}/analyze
    API->>API: 调用 OpenAI 兼容接口 (失败/无Key自动降级为模板)
    API-->>FE: 返回结构化研判结论与处置建议
```

---

## 6. 数据库设计（SQLite WAL）

### 6.1 E-R 关系图

```mermaid
erDiagram
    INGEST_BATCHES ||--o{ NORMALIZED_EVENTS : contains
    INGEST_BATCHES ||--o{ ALERTS : generates
    INGEST_BATCHES ||--o{ INCIDENTS : produces
    RULES ||--o{ ALERTS : triggers
    INCIDENTS ||--o{ ALERTS : groups
    ALERTS ||--o{ ALERT_EVENTS : references
    NORMALIZED_EVENTS ||--o{ ALERT_EVENTS : evidences

    INGEST_BATCHES {
        string batch_id PK
        string name
        string mode
        string platform
        string status
        int total_events
        int total_alerts
        datetime created_at
        datetime completed_at
    }

    NORMALIZED_EVENTS {
        string event_id PK
        string batch_id FK
        datetime timestamp
        string platform
        string source_type
        string host
        string actor_user
        string actor_process
        int actor_pid
        string source_ip
        string action
        string resource_type
        string resource_target
        string outcome
        string risk_domain
        string metadata_json
        text raw_log
        int line_number
    }

    RULES {
        string rule_id PK
        string name
        string platform
        string risk_domain
        string severity
        string rule_type
        string stage
        boolean enabled
        string config_json
        string description
        datetime updated_at
    }

    ALERTS {
        string alert_id PK
        string batch_id FK
        string rule_id FK
        string incident_id FK
        string title
        string risk_domain
        string severity
        string stage
        string status
        string host
        string actor_summary
        string target_summary
        datetime first_seen
        datetime last_seen
        int event_count
        string detail_json
    }

    INCIDENTS {
        string incident_id PK
        string batch_id FK
        string title
        string risk_domain
        string severity
        string status
        string host
        string stages_json
        string summary
        string analysis_source
        text analysis_markdown
        datetime first_seen
        datetime last_seen
        datetime updated_at
    }

    ALERT_EVENTS {
        string alert_id PK
        string event_id PK
    }
```

### 6.2 SQLite 性能与并发配置

- 启用 `PRAGMA journal_mode=WAL;` 与 `PRAGMA synchronous=NORMAL;` 与 `PRAGMA foreign_keys=ON;`。
- 关键查询索引：
  - `idx_events_batch_ts` (`batch_id`, `timestamp`)
  - `idx_events_source_domain` (`source_type`, `risk_domain`, `timestamp`)
  - `idx_alerts_incident_sev` (`incident_id`, `severity`, `risk_domain`)
  - `idx_incidents_batch_status` (`batch_id`, `status`, `severity`)

---

## 7. REST 与 SSE API 契约

所有接口统一挂在 `/api/v1` 前缀下，返回标准 JSON，错误遵循 FastAPI `HTTPException` 规范。

### 7.1 仪表盘与统计
- `GET /api/v1/dashboard/overview?batch_id=`：返回综合安全评分（0-100）、日志总量、安全告警数、隐私侵犯数、高危事件数、时间分布序列、Top 攻击源 IP、Top 受访敏感资源、各日志源占比。

### 7.2 日志接入、回放与上报
- `POST /api/v1/ingest/upload`：`multipart/form-data` 上传一个或多个日志文件（支持指定 `source_type` 或 `auto` 自动检测），同步完成解析、规则检测与关联，返回 `batch_id` 与统计摘要。
- `POST /api/v1/ingest/push`：标准 HTTP JSON 上报接口（`{platform, source_type, host, lines: [...]}`），供外部采集脚本或二期 Android 推送端接入。
- `GET /api/v1/replay/scenarios`：列出 3 套内置仿真剧本及其简介、事件数、预期触发场景。
- `POST /api/v1/replay/start`：启动剧本实时回放（`{scenario_id, speed: 1 | 5 | 20 | 0}`，`0` 表示极速全量导入）。
- `POST /api/v1/replay/{session_id}/pause` / `resume` / `stop`：控制回放状态。
- `GET /api/v1/batches` / `DELETE /api/v1/batches/{batch_id}`：查看历史分析批次或一键清空重置演示数据。
- `GET /api/v1/stream/events`：SSE（`text/event-stream`）实时事件流，推送 `replay_progress`、`alert_created`、`incident_updated`、`replay_completed`。

### 7.3 事件、攻击链、图谱与研判
- `GET /api/v1/incidents?batch_id=&risk_domain=&severity=&status=`：分页获取聚合事件列表（支持按安全/隐私、级别、处置状态筛选）。
- `GET /api/v1/incidents/{incident_id}`：获取事件详情，包含完整**跨日志攻击链时间线**（按时间排序的 Alerts 及关联原始日志证据行）。
- `GET /api/v1/incidents/{incident_id}/graph`：返回 ECharts Graph 所需的 `nodes`、`links`、`categories`。
- `PATCH /api/v1/incidents/{incident_id}/status`：更新事件处置状态（`open` / `investigating` / `confirmed` / `false_positive` / `resolved`）。
- `POST /api/v1/incidents/{incident_id}/analyze`：触发研判（优先调用 OpenAI 兼容接口，不可用时自动降级为模板研判，返回 `analysis_source: "openai_compatible" | "template_fallback"` 与结构化 Markdown 研判结果）。
- `GET /api/v1/alerts`：查询单条原子/聚合告警列表。

### 7.4 日志检索、规则管理与报告导出
- `GET /api/v1/logs?batch_id=&source_type=&risk_domain=&action=&q=&page=&page_size=`：多条件分页检索归一化事件与原始日志文本。
- `GET /api/v1/rules`：列出全部检测规则及运行状态。
- `PATCH /api/v1/rules/{rule_id}`：在线启停规则或微调参数（如 `threshold`、`window_seconds`、`severity`）。
- `GET /api/v1/reports/export?format=markdown|html&batch_id=&incident_id=`：导出完整安全与隐私审计报告（`Content-Disposition: attachment` 下载 `.md` 或自包含样式的 `.html`）。
- `GET /api/v1/system/capabilities`：返回当前已注册的 Parser 列表（Linux 3 类 + Android 契约适配器）及 LLM 联调连接状态（脱敏，不暴露 API Key）。

---

## 8. OpenAI 兼容研判与降级策略

### 8.1 配置项（`.env` / 环境变量）
```env
LOGSENTINEL_LLM_BASE_URL=https://api.openai.com/v1
LOGSENTINEL_LLM_API_KEY=
LOGSENTINEL_LLM_MODEL=gpt-4o-mini
LOGSENTINEL_LLM_TIMEOUT=15
```
兼容任意 OpenAI Chat Completions 协议服务（OpenAI、DeepSeek、硅基流动、本地 Ollama `http://localhost:11434/v1` 等）。

### 8.2 研判流水线与安全边界
1. **输入构造**：仅向模型发送当前 `Incident` 的结构化摘要、攻击阶段时间线与至多 15 条关键脱敏/截断证据日志，避免上下文溢出。
2. **输出结构**：统一约束输出四段内容——「事件定性与威胁等级」「攻击与隐私侵犯链路复盘」「潜在影响评估」「分层处置与加固建议」。
3. **自动降级**：当 `LOGSENTINEL_LLM_API_KEY` 为空、网络不可达、HTTP 状态非 200 或超过 15 秒超时，自动执行 `TemplateAnalyst` 生成同样四段结构的专业研判报告，并在界面以徽标明确标注「本地模板研判（离线兜底）」或「AI 研判（OpenAI 兼容）」。

---

## 9. 前端信息架构与深色 SOC 视觉规范

### 9.1 深色 SOC 设计语言（Dark Mode Only）
- **色彩体系**：
  - 主画布：`#090D16`（深空黑蓝）
  - 卡片容器：`#111827`（深石板灰），边框 `1px solid #1F2937`
  - 正文主色：`#F3F4F6`，次级标签：`#9CA3AF`
  - **风险域语义双色（核心视觉区分）**：
    - 安全威胁（Security）：`#F43F5E`（危急红）/ `#F97316`（高危橙）
    - 隐私侵犯（Privacy）：`#A855F7`（高敏紫）/ `#EC4899`（隐私洋红）
    - 正常基线 / 安全状态：`#10B981`（翠绿）；信息级：`#38BDF8`（青蓝）
- **字体**：中文/界面无衬线字体 + 等宽字体（`JetBrains Mono` / `monospace`）专门渲染 IP、PID、文件路径与原始日志行。
- **布局骨架**：左侧固定窄导航栏（5 个核心入口 + 顶部平台状态/批次选择器）+ 顶部状态条（当前回放进度条与快捷暂停/倍速控件）+ 主工作区。

### 9.2 五大页面设计

| 页面 | 路由 | 核心模块与交互 |
| :--- | :--- | :--- |
| **1. 态势总览大屏** | `/` | 4 枚 KPI 卡片（安全风险评分、总事件数、安全告警数、隐私侵犯数）+ ECharts 时间趋势双折线图（安全 vs 隐私）+ 敏感资源受访 Top 柱状图 + 实时告警滚动流 + 「一键启动答辩演示回放」快捷按钮。 |
| **2. 日志接入与回放** | `/ingest` | 左侧：3 套内置剧本卡片（含剧本说明、倍速选择 `1x/5x/20x/瞬时`、启动/暂停/重置按钮与实时进度条）；右侧：多文件拖拽上传区（自动识别 `auth/syslog/auditd`）+ 可折叠的 HTTP 上报接口 `curl` 调试示例 + 历史批次管理表。 |
| **3. 安全与隐私事件中心** | `/incidents` | 顶部：安全/隐私双域 Tab + 级别/状态过滤 + 「导出审计报告（Markdown / HTML）」按钮；主区：高危 Incident 卡片列表；详情抽屉/二级页：**跨日志攻击链时间线** + **ECharts 主体-资源关系图谱** + 关联原始日志高亮证据区 + **AI/模板一键研判** + 状态流转按钮。 |
| **4. 原始日志检索** | `/logs` | 搜索框 + 来源（`auth`/`syslog`/`auditd`/`logcat`）与风险域筛选 + 虚拟/分页日志表格（展示归一化字段）+ 行展开查看完整原始日志与 `metadata` JSON。 |
| **5. 规则管理 Studio** | `/rules` | 规则分类统计 + 规则列表表格（含安全/隐私标签、级别、触发次数）+ 开关即时启停 + 点击打开侧边抽屉微调阈值/时间窗/级别并即时保存。 |

### 9.3 前端打分验收与迭代打磨闭环
- **验收机制**：所有核心页面完成后，截取各核心页面与关键交互状态（大屏、实时回放、攻击链时间线、关系图谱、日志检索、规则管理）交由 Antigravity 中的 **Claude Opus 5.5** 进行严格打分验收。
- **核心评分维度**：深色 SOC 视觉一致性与去模板化、安全/隐私双语义辨识度、ECharts 图表与关系图谱清晰度、排版留白与信息密度、交互反馈完整性（加载/空态/高亮联动）。
- **闭环规则**：设定明确通过线（例如综合 ≥ 85/100 且无明显布局/交互硬伤）；**验收不通过则逐条按扣分项打磨优化并重新提交复审，直至通过验收**。

---

## 10. 仿真数据集生成器设计

位于 `datasets/generator.py`，可确定性生成（固定随机种子 `seed`）严格符合 Ubuntu Linux 原始格式的 `auth.log`、`syslog`、`audit.log` 三文件组合，并在 `datasets/scenarios/` 预置以下 3 套场景包：

1. **`scenario_intrusion_privacy`（约 450 行）**：
   - 背景噪声：正常定时任务、常规用户 SSH 密钥登录、系统服务心跳。
   - 完整攻击链：外部 IP `185.220.101.45` 在 2 分钟内对 `alice` 发起 12 次 SSH 暴力破解 → 第 13 次爆破登录成功 → 执行 `sudo cat /etc/shadow` 提权探查 → 通过 `python3` 脚本批量读取 `/home/alice/.ssh/id_rsa` 与 `/home/alice/Documents/` 下的个人合同/财报文件。
   - 预期产出：触发 `SEC-001`、`SEC-002`、`SEC-003`、`PRIV-001`、`PRIV-002`、`PRIV-004` 并自动关联为 1 条 Critical 级跨三源完整 `Incident`。
2. **`scenario_stealth_privacy`（约 320 行）**：
   - 背景噪声：常规桌面/开发主机活动。
   - 隐私侵犯链：伪装后台进程 `media-syncd` 在凌晨 02:30 由异常 `cron` 拉起 → 静默访问 `/home/bob/.config/google-chrome/Default/Login Data` 窃取凭证 → 访问 `/dev/video0` 摄像头与 `/dev/snd/pcmC0D0c` 音频采集设备。
   - 预期产出：触发 `SEC-005`、`PRIV-001`、`PRIV-003`、`PRIV-005` 并关联为 1 条 Critical 级纯隐私侵犯 `Incident`。
3. **`scenario_normal_baseline`（约 300 行）**：
   - 正常运维行为：`sshd` 正常密钥登录、普通 `sudo apt update`、`sshd` 自身读取主机密钥（验证白名单排除）、1~2 次零散单次输错密码（未达爆破阈值）。
   - 预期产出：**0 条高危安全/隐私告警**，答辩时用于直接向评委证明系统的低误报控制能力。

---

## 11. 推荐目录结构

```text
logsentinel/
├── README.md                          # 一键启动指南、架构概览与答辩演示脚本
├── idea.md                            # 项目规格说明
├── docs/
│   ├── decisions-logsentinel.md       # 需求访谈决策记录
│   └── architecture.md                # 本文档（完整架构设计）
├── datasets/
│   ├── generator.py                   # 确定性高仿真 Linux 日志生成器
│   ├── scenarios/
│   │   ├── scenario_intrusion_privacy/
│   │   ├── scenario_stealth_privacy/
│   │   └── scenario_normal_baseline/
│   └── android_sample/
│       └── sample_logcat.log          # 二期 Android 契约样例日志
├── backend/
│   ├── pyproject.toml
│   ├── .env.example
│   ├── rules/
│   │   ├── linux_security.yaml
│   │   ├── linux_privacy.yaml
│   │   ├── correlations.yaml
│   │   └── android_contract.yaml
│   ├── app/
│   │   ├── main.py                    # FastAPI 入口 + 静态文件托管（演示模式）
│   │   ├── core/                      # config.py, database.py, sse.py
│   │   ├── domain/                    # models.py (NormalizedEvent 等领域实体)
│   │   ├── parsers/                   # base.py, registry.py, auth.py, syslog.py, auditd.py, android_logcat.py
│   │   ├── engine/                    # rule_loader.py, rule_engine.py, correlator.py, pipeline.py
│   │   ├── repositories/              # orm_models.py, batch_repo.py, event_repo.py, alert_repo.py, incident_repo.py, rule_repo.py
│   │   ├── services/                  # replay_service.py, graph_service.py, analyst_service.py, report_service.py
│   │   ├── templates/                 # report.md.j2, report.html.j2
│   │   └── api/                       # v1 路由模块 (dashboard, ingest, replay, incidents, logs, rules, reports, stream)
│   └── tests/
│       ├── test_parsers.py            # 三源 Linux 解析单测
│       ├── test_android_contract.py   # 二期 Android 扩展契约单测
│       ├── test_rule_engine.py        # 单条/滑动窗口/白名单/关联单测
│       ├── test_scenarios_e2e.py      # 三套场景端到端回归测试（含零误报断言）
│       └── test_api.py                # FastAPI 接口与报告导出测试
├── frontend/
│   ├── package.json
│   ├── vite.config.ts
│   ├── tailwind.config.ts
│   └── src/
│       ├── api/                       # 类型安全的 REST + SSE 客户端
│       ├── types/                     # 与后端 Schema 对齐的 TS 接口
│       ├── components/                # Layout, KpiCard, AttackTimeline, IncidentGraph, SeverityBadge, ReplayBar
│       └── pages/                     # DashboardPage, IngestReplayPage, IncidentsPage, LogExplorerPage, RulesPage
└── scripts/
    ├── dev.sh                         # 开发模式一键同时拉起前后端
    └── demo.sh                        # 构建前端并由 FastAPI 单端口启动离线演示
```

---

## 12. 测试与质量保证策略

| 测试层级 | 工具与范围 | 核心验收断言 |
| :--- | :--- | :--- |
| **解析器单元测试** | `pytest` (`test_parsers.py`) | 覆盖 `auth.log`、`syslog`、多行 `auditd` 聚合解析，验证时间戳、主体、动作与目标资源准确提取，以及畸形行容错不崩溃。 |
| **扩展性契约测试** | `pytest` (`test_android_contract.py`) | 使用 `AndroidLogcatParser` + `sample_logcat.log` + `ANDR-001` 规则走通完整 `IngestionPipeline`，验证零引擎改动即可支持新平台。 |
| **检测与关联测试** | `pytest` (`test_rule_engine.py`) | 验证单条匹配、白名单排除、事件时间滑动窗口（跨 5 分钟边界）、冷却抑制、跨三源攻击链合并。 |
| **场景端到端回归** | `pytest` (`test_scenarios_e2e.py`) | 跑通 3 套预置场景：①② 准确产出预期 Incident 与关系图谱节点；③ 正常基线场景断言 **0 条误报告警**。 |
| **接口与降级测试** | `pytest` + `TestClient` (`test_api.py`) | 验证文件上传、HTTP 上报、规则启停、无 Key 时 LLM 自动降级为模板研判、Markdown 与 HTML 报告成功生成且非空。 |
| **前端视觉与交互验收** | Antigravity **Claude Opus 5.5** 截图打分验收 | 对 5 个核心页面及攻击链/关系图谱交互状态进行多维度打分评审；未达标则按扣分项持续打磨并复审，直至通过。 |

---

## 13. 14 天开发里程碑与风险兜底

| 阶段 | 天数 | 核心产出 | 阶段验收标准 |
| :--- | :--- | :--- | :--- |
| **Phase 1：骨架与数据** | Day 1–2 | 初始化仓库与前后端工程；编写 `datasets/generator.py` 生成 3 套高仿真场景包 + Android 样例；落地 `NormalizedEvent` 与 SQLite WAL 表结构。 | 一键生成 3 套场景日志，数据库建表成功。 |
| **Phase 2：解析与规则引擎** | Day 3–5 | 实现 `ParserRegistry`、3 个 Linux 解析器 + `AndroidLogcatParser`；实现 YAML 规则加载、单条/时间窗引擎、跨三源攻击链关联器与核心 `pytest` 单测。 | 3 套场景在后端跑通并全部通过 `pytest` 断言（含零误报与 Android 契约测试）。 |
| **Phase 3：后端业务 API** | Day 6–7 | 实现上传、HTTP 上报、实时回放器 + SSE 广播、`IncidentGraphService`、OpenAI 兼容研判+模板降级、`ReportService`（MD/HTML 双导出）。 | Swagger/OpenAPI 全链路接口联调通过，导出报告可读美观。 |
| **Phase 4：前端核心闭环** | Day 8–11 | 搭建深色 SOC 布局与组件；依次完成「态势大屏（接 SSE）」「日志接入与剧本回放」「事件中心（攻击链时间线 + ECharts 关系图谱 + 研判 + 导出）」「日志检索」「规则管理」。 | 5 页前后端打通，支持 3 分钟答辩流程顺滑演示，准备进入验收。 |
| **Phase 5：验收打磨与答辩演练** | Day 12–14 | 将前端 5 页与核心交互截图提交 Antigravity 的 **Claude Opus 5.5** 打分验收，针对扣分项循环打磨直至通过；编写 `scripts/demo.sh` 单端口离线启动脚本；补齐 `README.md` 与答辩演示脚本；真机断网演练一遍。 | 通过 Claude Opus 5.5 前端打分验收；拔网线执行 `./scripts/demo.sh` 在 30 秒内完成启动并跑通全部 3 套场景。 |

> **工期兜底红线（Day 11 检查点）**：若 Day 11 结束时进度滞后，立即触发裁剪规则——①「规则管理页」收口为只读展示 + 启停开关（砍掉复杂参数表单）；②「研判功能」直接默认使用高质量模板研判（保留 OpenAI 兼容代码但不再花时间调 Prompt 细节），确保 100% 精力保住**三源解析 + 攻击链时间线 + 关系图谱 + 大屏实时回放 + 双格式报告导出**。
