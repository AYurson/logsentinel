# Phase 2 执行计划：插件化解析器与三阶段检测关联引擎（Day 3–5）

> 关联架构文档：[docs/architecture.md](./architecture.md)
> 分工策略：Wave 1 并行完成解析器层（`rivet`）与 YAML 规则集（`qwen`）；Wave 2 并行完成规则/关联/管道引擎与仓储层（`rivet`）以及 Phase 2 完整测试套件（`qwen`）。

---

## 共享接口契约（所有模块严格遵守）

### 1. 解析器契约（`backend/app/parsers/`）
- `ParseContext`（Pydantic / dataclass，位于 `backend/app/parsers/base.py`）：
  - `batch_id: str`
  - `default_host: str = "ubuntu-soc"`
  - `default_year: int = 2026`
  - `uid_map: dict[int, str]`（默认含 `{0: "root", 1000: "alice", 1001: "bob", 1002: "dave"}`，便于 auditd 将 `auid`/`uid` 映射为用户名，未知 UID 回退为 `f"uid:{uid}"`；`auid=4294967295` 视为未设置并回退到 `uid`）
- `BaseLogParser(ABC)`（位于 `backend/app/parsers/base.py`）：
  - 类属性：`platform: Platform`、`source_type: SourceType`
  - `can_parse(self, sample_lines: list[str]) -> float`（返回 `0.0 ~ 1.0` 置信度）
  - `parse_lines(self, lines: list[str], context: ParseContext) -> list[NormalizedEvent]`
- `ParserRegistry`（位于 `backend/app/parsers/registry.py`）：
  - `register(self, parser: BaseLogParser) -> None`
  - `get(self, source_type: str | SourceType) -> BaseLogParser`（找不到抛 `KeyError`）
  - `detect_and_get(self, sample_lines: list[str], min_confidence: float = 0.3) -> BaseLogParser`（找不到抛 `ValueError`）
  - `list_capabilities(self) -> list[dict[str, str]]`（返回 `[{"platform": ..., "source_type": ..., "parser_class": ...}]`）
  - `create_default_registry() -> ParserRegistry`（默认注册 `AuthLogParser`, `SyslogParser`, `AuditdParser`, `AndroidLogcatParser`）
- 各解析器输出字段规范：
  1. **`AuthLogParser`** (`platform=linux`, `source_type=auth`)：
     - `Failed password for (invalid user )?<user> from <ip> port <port>` → `action=auth_failed`, `outcome=failure`, `risk_domain=security`, `actor_user=<user>`, `actor_process="sshd"`, `source_ip=<ip>`, `resource_type=account`, `resource_target=<user>`, `metadata={"auth_method": "password", "port": <port>}`
     - `Accepted (password|publickey) for <user> from <ip> port <port>` → `action=auth_success`, `outcome=success`, `risk_domain=security`, `actor_user=<user>`, `actor_process="sshd"`, `source_ip=<ip>`, `resource_type=account`, `resource_target=<user>`, `metadata={"auth_method": <method>, "port": <port>}`
     - `sudo: <user> : TTY=<tty> ; PWD=<pwd> ; USER=<target_user> ; COMMAND=<cmd>` → `action=privilege_escalation`, `outcome=success`, `risk_domain=security`, `actor_user=<user>`, `actor_process="sudo"`, `resource_type=process`, `resource_target=<cmd>`, `metadata={"tty": <tty>, "pwd": <pwd>, "target_user": <target_user>, "command": <cmd>}`
     - `useradd` / `usermod` / `su:` → `action=account_change` 或 `privilege_escalation`
     - 其他可解析的标准 syslog auth 行（如 `Connection closed`, `pam_unix`, `systemd-logind`）→ `action=system_event`, `risk_domain=neutral`, `outcome=unknown`
  2. **`SyslogParser`** (`platform=linux`, `source_type=syslog`)：
     - `CRON[pid]: (<user>) CMD (<cmd>)` → `action=process_exec`, `outcome=success`, `actor_user=<user>`, `actor_process="CRON"`, `actor_pid=<pid>`, `resource_type=process`, `resource_target=<cmd>`, `metadata={"command": <cmd>, "trigger": "cron"}`
     - 含 `/dev/video` 或 `/dev/snd` 的进程捕获日志（如 `media-syncd[9142]: capture session started: /dev/video0`）→ `action=device_access`, `outcome=success`, `risk_domain=privacy`, `resource_type=device`, `resource_target=<dev_path>`
     - 含反向 Shell / 管道下载执行关键字（`bash -i`, `nc -e`, `/dev/tcp/`, `curl .*\|.*sh`, `wget .*\|.*sh`）→ `action=process_exec`, `risk_domain=security`, `resource_type=process`, `resource_target=<msg>`
     - 其他标准 syslog 行 → `action=system_event`, `risk_domain=neutral`, `resource_type=host`
  3. **`AuditdParser`** (`platform=linux`, `source_type=auditd`)：
     - 先按 `msg=audit(<epoch>:<serial>)` 聚合同一组 `SYSCALL` / `CWD` / `PATH` / `PROCTITLE` 记录；无 `serial` 的孤立行跳过或降级单行处理。
     - 从 `SYSCALL` 提取：`epoch` → UTC `timestamp`、`syscall`（`257`/`2` 映射 `file_read` 或目标为 `/dev/*` 时映射 `device_access`；`59` 映射 `process_exec`）、`success=yes/no` → `outcome`、`pid` → `actor_pid`、`comm` → `actor_process`、`auid`/`uid` 经 `uid_map` → `actor_user`、`tty`、`exe`、`ses`。
     - 从 `PATH` 提取 `name="..."` → `resource_target`；若路径以 `/dev/` 开头则 `resource_type=device`, `action=device_access`, `risk_domain=privacy`；若路径命中隐私/高敏文件（`/etc/shadow`, `.ssh/id_`, `Login Data`, `logins.json`, `/Documents/`）则 `risk_domain=privacy`（其他文件默认 `neutral`）。
     - 从 `PROCTITLE` 解码十六进制 ASCII（`\x00` 替换为空格）存入 `metadata["proctitle"]`；同时将 `syscall`, `tty`, `exe`, `cwd`, `serial`, `uid`, `auid` 存入 `metadata`；`raw_log` 保留整组多行拼接（`\n` 分隔），`line_number` 为该组首行行号。
  4. **`AndroidLogcatParser`** (`platform=android`, `source_type=logcat`)：
     - 跳过 `--------- beginning of ...` 分隔行；解析 `MM-DD HH:MM:SS.mmm PID TID LEVEL TAG: message`。
     - 对 `TAG` 为 `AppOps` 或 `PermissionManager` 且包含敏感权限（`CAMERA`, `READ_CONTACTS`, `ACCESS_FINE_LOCATION`, `RECORD_AUDIO`, `READ_SMS`）的行：提取 `package=<pkg>` → `actor_process`、`uid=<uid>` → `actor_user`、权限名归一化为 `android.permission.<PERM>` → `resource_target`、`action=permission_use`, `resource_type=permission`, `risk_domain=privacy`, `outcome=success`（若 `mode=ALLOWING`/`granted=true`/`access=SUCCEED`），并将 `background: bool`（是否含 `while-in-use=false` 或 `(background)`）、`tag`、`op` 存入 `metadata`。
     - 其他合法 logcat 行 → `action=system_event`, `resource_type=host`, `risk_domain=neutral`。

### 2. YAML 规则结构契约（`backend/rules/*.yaml`）
每个 YAML 文件顶层为 `rules: [...]` 列表。每条规则支持以下统一字段：
- 公共字段：`id`, `name`, `enabled`, `platform`, `risk_domain`, `severity`, `stage`, `type`（`single` | `threshold` | `sequence` | `correlation`）, `description`, `remediation`（字符串列表）
- `match`（用于 `single` / `threshold`）：
  - `source_type`: 字符串或字符串列表
  - `action`: 字符串或字符串列表
  - `outcome`: 可选字符串
  - `resource_target_glob`: 可选通配符列表（`fnmatch` 任一匹配）
  - `resource_target_regex`: 可选正则列表（任一 `re.search` 匹配）
  - `metadata_regex`: 可选字典 `{key: regex_or_list}`
  - `metadata_equals`: 可选字典 `{key: value_or_list}`
  - `exclude_actor_process`: 可选排除进程名列表
  - `exclude_resource_target_regex`: 可选排除正则列表
  - `hour_range_utc`: 可选 `[start_hour, end_hour]`（如 `[0, 6]` 表示 UTC 00:00-05:59）
- `type: threshold` 额外字段：`group_by`（字段名列表，如 `["host", "source_ip"]`）、`window_seconds`、`threshold`、`cooldown_seconds`
- `type: sequence` 额外字段（用于 `SEC-002` 爆破后登录成功）：`group_by`（如 `["host", "source_ip"]`）、`window_seconds`、`precondition_rule_id`（如 `"SEC-001"`，表示同一分组在窗口内已先触发该规则）+ `match`（后续触发事件条件，如 `action: auth_success`）
- `type: correlation` 额外字段（用于 `CORR-001` / `CORR-002`）：`window_seconds`、`group_by_entity`（如 `["host"]`）、`sequence_rules`（每项含 `stage_name` 与 `rule_ids` 列表）、`min_stages_matched`、`summary_template`

### 3. 引擎与仓储契约（`backend/app/engine/` & `backend/app/repositories/`）
- `backend/app/engine/rule_loader.py`：`RuleDefinition`（Pydantic）与 `load_rules_from_dir(rules_dir: Path) -> list[RuleDefinition]`
- `backend/app/engine/rule_engine.py`：
  - `AlertCandidate`（包含 `rule_id, title, risk_domain, severity, stage, host, actor_summary, target_summary, first_seen, last_seen, event_ids, detail`）
  - `RuleEngine(rules: list[RuleDefinition])`：
    - `evaluate_event(event: NormalizedEvent) -> list[AlertCandidate]`（支持流式逐条评估，用于回放器）
    - `evaluate_batch(events: list[NormalizedEvent]) -> list[AlertCandidate]`（按 `timestamp` 升序评估，保证事件时间确定性）
- `backend/app/engine/correlator.py`：
  - `IncidentCandidate`（包含 `rule_id, title, risk_domain, severity, host, stages, summary, first_seen, last_seen, alert_ids`）
  - `IncidentCorrelator(correlation_rules: list[RuleDefinition])`：
    - `correlate(alerts: list[AlertCandidate]) -> list[IncidentCandidate]`
- `backend/app/engine/pipeline.py`：
  - `PipelineResult`（`batch_id, events_ingested, alerts_created, incidents_created, triggered_rule_ids`）
  - `IngestionPipeline(session: Session, registry: ParserRegistry, rules: list[RuleDefinition])`：
    - `sync_rules_to_db() -> int`（将 YAML 规则幂等写入 `rules` 表，保留已存在的用户启停/参数修改）
    - `ingest_sources(batch_name: str, sources: list[tuple[str | None, list[str]]], mode: str = "upload", platform: str = "linux", default_host: str = "ubuntu-soc", default_year: int = 2026) -> PipelineResult`
    - `ingest_scenario_dir(scenario_dir: Path, mode: str = "replay") -> PipelineResult`
- `backend/app/repositories/`：`batch_repo.py`, `event_repo.py`, `alert_repo.py`, `incident_repo.py`, `rule_repo.py`（均基于 SQLAlchemy `Session` 封装 CRUD 与常用过滤查询）。

---

## 任务拆解（两波并行）

### Wave 1（并行）
- **Task A（`rivet` · `deepseek-flash`）**：实现 `backend/app/parsers/{__init__,base,registry,auth,syslog,auditd,android_logcat}.py`。
- **Task B（`qwen` · `qwen3.8-flash`）**：实现 `backend/rules/{linux_security,linux_privacy,correlations,android_contract}.yaml`（全部 13 条规则，精确对齐 3 套场景与 Android 样例，确保 `scenario_normal_baseline` 零误报）。

### Wave 2（Wave 1 完成后并行）
- **Task C（`rivet` · `deepseek-flash`）**：实现 `backend/app/engine/{__init__,rule_loader,rule_engine,correlator,pipeline}.py` 与 `backend/app/repositories/{batch_repo,event_repo,alert_repo,incident_repo,rule_repo}.py`。
- **Task D（`qwen` · `qwen3.8-flash`）**：实现 Phase 2 完整测试套件 `backend/tests/{test_parsers,test_android_contract,test_rule_engine,test_scenarios_e2e}.py`。
