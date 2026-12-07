# LogSentinel -- 日志安全与隐私侵犯分析平台

## 1. 项目定位与目标
- **定位**：软件工程课程结课演示平台（单人独立完成，**端到端流程跑通 + 答辩可视化效果 + 工程质量并重**）。
- **周期**：**14 Days**。
- **运行约束**：支持**离线一键本地复现**，免装 Docker 与独立数据库；不做复杂多租户/登录权限系统，聚焦核心分析闭环与软件工程架构规范。

## 2. 输入与检测范围
- **一期输入（Linux 主机级三大原始日志）**：
  - `auth.log`：认证、SSH 登录、sudo 提权与账号变更。
  - `syslog`：系统守护进程、异常命令执行与网络/服务行为。
  - `auditd`：系统调用与文件/设备访问审计（敏感文件读取、用户隐私目录与摄像头/麦克风等设备访问）。
- **核心检测维度（行为级，不做正文 PII 正则扫描）**：
  - **安全威胁（Security）**：SSH 暴力破解、暴力破解后异常登录成功、提权（sudo/su/root）、可疑反弹 Shell 与异常后台进程。
  - **隐私侵犯（Privacy）**：非授权主体读取 `/etc/shadow`、`~/.ssh/*`、浏览器凭证/Cookie、用户私有文档目录，以及后台静默访问摄像头 `/dev/video*`、音频设备等敏感资源。
- **二期预留（Android 设备日志）**：
  - 在架构层通过统一归一化事件模型（`NormalizedEvent`）与插件化 `ParserRegistry`（适配器/策略模式）预留平台扩展点。
  - 代码内提供极简 `AndroidLogcatParser` 契约适配器、1 份样例 `logcat` 数据与对应单元测试，验证开闭原则（OCP），不做 Android 专属前端页面与全量规则。

## 3. 核心能力与架构概览
- **三合一日志接入**：离线文件上传 + 内置场景实时回放器（SSE 实时推送）+ 标准 HTTP 日志上报接口。
- **分析与研判引擎**：
  - 声明式 **YAML 规则引擎**：支持单条事件匹配、时间窗聚合（如 5 分钟内 SSH 失败 ≥ 5 次）、跨日志源攻击链关联（Kill Chain Incident）。
  - **可选 LLM 研判**：基于 OpenAI 兼容接口（可接 OpenAI / DeepSeek / Ollama），未配置或离线时自动降级为结构化模板研判与处置建议。
- **内置仿真数据集与生成器**：
  - 提供高仿真场景日志生成器，内置 3 套混合真实背景噪声的 Linux 场景包：
    1. `scenario_intrusion_privacy`：SSH 爆破 → 登录成功 → sudo 提权 → 窃取敏感隐私文件。
    2. `scenario_stealth_privacy`：异常后台进程偷读用户凭证/SSH 私钥与访问摄像头设备。
    3. `scenario_normal_baseline`：正常运维基线 + 零散低频探测（用于验证低误报率）。
  - 同时兼容导入真实 Ubuntu / CentOS 导出的原生日志文件。

## 4. 前端页面与可视化（深色 SOC 风格）
精悍 5 页闭环：
1. **态势总览大屏（Dashboard）**：风险评分、安全/隐私分类统计、时间趋势、Top 攻击源 IP 与高频受访敏感资源、实时告警流与回放快捷入口。
2. **日志接入与剧本回放（Ingest & Replay）**：文件拖拽上传、3 套内置剧本一键启动/倍速/暂停回放、HTTP 上报接口调试示例。
3. **安全与隐私事件中心（Incidents & Alerts）**：双领域筛选、**跨日志攻击链时间线**、**主体-进程-资源关系图谱（ECharts Graph）**、原文证据高亮、AI/模板研判、事件状态处置与审计报告导出（Markdown + HTML 双格式）。
4. **原始日志检索（Log Explorer）**：按时间、日志源、风险领域与关键字检索归一化事件与原始日志行。
5. **规则管理（Rule Studio）**：查看内置 YAML 规则、在线启停与阈值微调。

- **前端验收门禁**：前端页面完成后，交由 Antigravity 中的 **Claude Opus 5.5** 进行视觉与交互打分验收；未通过验收则持续打磨优化并复审，直至达标。

## 5. 技术栈与交付物
- **后端**：Python 3.12 + FastAPI + SQLAlchemy + SQLite（WAL 模式）+ Pydantic + PyYAML + `pytest`。
- **前端**：React + TypeScript + Vite + Tailwind CSS + ECharts（深色模式）。
- **部署**：开发期前后端分离启动；演示模式支持单端口静态托管一键运行。
- **工程交付物**：源码仓库、一键启动 `README.md`、架构设计文档（[docs/architecture.md](./docs/architecture.md)）、决策记录（[docs/decisions-logsentinel.md](./docs/decisions-logsentinel.md)）及核心单元测试与接口测试。
- **14 天裁剪红线（MoSCoW）**：若后期工期吃紧，优先裁剪「规则在线复杂新增」与「LLM 真实联调（使用模板兜底）」，死保「三源解析 + 跨日志攻击链时间线 + 主体-资源关系图谱 + 大屏实时回放 + 报告导出 + Android 契约单测」。
