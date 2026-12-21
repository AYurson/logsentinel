# LogSentinel Visual & Copy Rules (`DESIGN.md`)

> 记录用户明确纠正过的界面、信息架构与文案准则，后续所有页面改动必须严格遵守。

## 1. 一页一焦点，分散页面而非堆砌
- **不要把所有图表和工具塞进同一个页面**：
  - `/`（总览）仅展示 4 个核心指标 + 双域风险趋势 + 极简最新告警列表（一屏看重点，充足留白）。
  - `/analytics`（风险统计）独立承载 Top 受访敏感资源、日志源占比与 Top 攻击源 IP。
  - `/ingest`（仿真与上传）、`/api-ingest`（HTTP API 接入演示）、`/batches`（批次管理）拆为独立页面，互不拥挤。
- **单事件详情默认占满全宽**：`/incidents` 左侧事件列表与筛选器默认可折叠（查看单个事件时默认收起，让详情页占全宽，点「事件列表」随时展开切换）。

## 2. 极简文案与去小字堆砌（De-slop）
- **非详情页只留结论与标题，不塞技术明细**：总览页「最新告警」每行只显示告警级别与总结标题，不展示 `user`、`process`、`pid`、规则 ID 或文件路径，用户点击后跳转事件详情页查看。
- **不写多余的副标题、页脚与自明解释**：顶栏 `<h1>` 旁不加解释句，卡片标题下不写“按告警扣分 / 点击跳转 / 按时间桶聚合”等小字说明，侧边栏不堆能力徽章墙，规则页不放 6 格小字统计条。
- **同一状态不重复说明**：顶栏已有批次选择器时，正文工具条不再重复展示 `统计口径 全局汇总 N 个批次`。
- **用直白中文替代内部术语**：不展示“归一化事件”，统一使用 **`日志事件`** / **`日志事件总量`**。

## 3. 深色视觉基准（macOS 暗色毛玻璃）与响应式纪律
- **三层中性深灰与通透材质（参考 `docs/glass.md`）**：
  - Level 0 Deepest `#1c1c1e`（画布底色与极低饱和中性灰微弱环境渐变、侧边栏基色、沉降区、`theme-color`），Level 1 Mid `#2c2c2e`（`rgba(44,44,46,0.84)` 卡片与主内容面，圆角 `10px`，`1px solid rgba(255,255,255,0.09)` 描边），Level 2 Light Grey `#3a3a3c`（工具栏、悬浮面板、Segmented 选中段、次级按钮）；
  - Vibrancy 通透层（侧边栏 `240px`、sticky 顶栏 `52px` 伪元素、`ReplayControlBar`、`BatchSelector` 下拉、`LlmConfigModal`、`RuleDrawer`、`IncidentListPanel`、ECharts Tooltip）使用半透明深灰配 `backdrop-filter: blur(24px~40px) saturate(180%)`、`1px` 白色 `8%–12%` 细描边与克制 `inset` 高光阴影，**严禁**高饱和彩色玻璃拟态光斑；
  - **严禁引入 macOS 顶部状态栏 / 菜单栏与红黄绿窗口控制圆点**，保留 LogSentinel 自有单一应用顶栏；
  - 暗色模式下交互过渡统一 `200ms ease-out`，**仅变颜色/背景/边框/透明度**，禁止 hover/active 位移或缩放（保留加载 spinner 与移动端抽屉显隐）。
- **字体与排版（仅暗色生效）**：窗口/页面大标题与侧栏品牌名使用衬线体 `Georgia, 'New York', 'Songti SC', 'Noto Serif CJK SC', 'Times New Roman', serif`，正文与控件使用 `SF Pro Text` 系统无衬线（`rgba(255,255,255,0.92)` / `0.62` / `0.44`），等宽使用 `SF Mono` + `tabular-nums`。
- **系统强调色与语义色（严禁紫色/洋红）**：全站（品牌图标、导航与页面图标、隐私域语义色、ECharts 图表、关系图谱及导出 HTML 报告）一律禁用紫色与洋红系（色相 `250°–340°`）；暗色唯一系统强调色为 System Blue `#0a84ff`（主按钮 `.btn-primary` 实心白字；切换态 `.btn-active`、侧栏/下拉/Tab/列表选中项使用半透明 `rgba(10,132,255,0.18)` 保持主次分明）；语义色采用 `security.critical #ff453a`、`security.high #ff9f0a`、`caution #ffd60a`、`baseline #30d158`、`privacy.sensitive #5ac8fa`、`privacy.magenta #40b3a2`，由 `frontend/tests/frontend.test.ts` 的色相与 CIELAB $\Delta E$ 守卫验证。
- **页面图标与响应式**：品牌图标采用 Lucide 低对比度中性灰盾徽（favicon 随深浅主题首帧同步切换）；侧栏导航图标默认低对比灰阶，激活态柔和提亮为系统蓝前景；长串使用 `[overflow-wrap:anywhere]`；桌面 `1440px` 表格免滚动，手机 `390px` 全路由 `0px` 横向溢出。

## 4. 浅色云母 Fluent 模式（Mica + Acrylic Fluent Light Mode）
- **切换与持久化**：顶栏批次选择器与后端状态之间提供「浅色 / 深色」单选按钮（Lucide `Sun` / `Moon`），即时切换并写入 `localStorage['logsentinel-theme']`；仅接受 `light | dark`，默认 `dark`。`index.html` 内联防闪烁脚本在首帧前同步 `data-theme`、`dark/light` class、`theme-color`（浅色 `#f3f2f1` / 暗色 `#1c1c1e`）、favicon 与 `color-scheme`。SSR / Node 测试环境安全回退深色。
- **云母画布与亚克力层级（参考 `docs/light.md`）**：
  - 画布为 `#f3f2f1` 叠加极柔和低饱和云母径向光斑；卡片 `.panel` 使用亚克力白 `rgba(255,255,255,0.72)` + `backdrop-filter: blur(20px) saturate(140%)` + `8px` 圆角 + `1px solid rgba(255,255,255,0.45)` 与双层柔阴影（仅 `.kpi-card` 等轻交互卡片在 hover 时微上浮 `-2px`，禁止对表格/图表主画布/抽屉/弹窗做 hover 上浮）；
  - 侧边栏（`224px`）、sticky 顶栏（`56px`，滤镜置于 `::before` 伪元素避免限制移动端 `fixed` 批次菜单定位）、`ReplayControlBar`、`BatchSelector` 下拉菜单、`LlmConfigModal`、`RuleDrawer`、`IncidentListPanel` 与 ECharts Tooltip 使用半透白亚克力 + `blur(20px~30px)` 与柔阴影；
  - **字体与文字**：全站统一 `'Segoe UI Variable', -apple-system, 'Segoe UI', 'PingFang SC', 'Microsoft YaHei', system-ui, sans-serif`（字重克制在 `400`/`600`，不启用衬线体 Georgia），数字/标识保留 `tabular-nums`；严禁使用纯黑文字 `#000000`，统一采用 Fluent 深灰 `#201f1e` / `#605e5c` / `#797775`。
- **圆角、控件与焦点纪律**：按钮 `2px`、输入框 `2px`、卡片/浮层/弹窗 `8px`、菜单项 `4px`、状态徽章 `999px` pill。全局 `:focus-visible` 为 `2px solid #0078d4` + `2px` offset；输入框聚焦使用底部 `2px` Fluent Blue 强调线（预留空间不跳动）。主按钮 `.btn-primary` 为实心 Fluent Blue `#0078d4` + 白字 + 蓝色柔阴影（hover 转 `#106ebe` 并微上浮 `2px`，active `scale(0.97)` 去阴影）；切换态 `.btn-active` 使用半透浅蓝底 `rgba(0,120,212,0.12)` + `#005a9e` 字与主按钮区分；破坏性操作保留 `#e81123`/`#a4262c` 错误红。过渡 `150ms–200ms ease-out`，尊重 `prefers-reduced-motion`。
- **高对比语义色与可区分徽章（全站严禁紫色 / 洋红）**：
  - 浅色色板：`security.critical #e81123`（fg `#a4262c`）、`security.high #d97706`（fg `#8a4b00`）、`caution #ffb900`（fg `#7d5700`）、`privacy.sensitive #0078d4`（fg `#004578`，Fluent 蓝）、`privacy.magenta #038387`（fg `#025b5e`，青钢）、`baseline #107c41`（fg `#0b6a38`，森绿，小面积状态点可点缀 `#00cc6a`）、`info #0078d4`（fg `#005a9e`）；
  - 浅色徽章按语义区分底色与边框：`危急` 为实心绯红底 `#c50f1f` + 纯白字/白点，`高危` 为暖琥珀浅底 `#fff4e5` + `#d97706` 边，`中危` 为淡暖黄底 `#fff9e6` + `#d49a00` 边，`安全威胁` 为淡红底 `#fde7e9` + `#e81123` 边，`隐私侵犯` 为 Fluent 浅蓝底 `#eff6fc` + `#0078d4` 边，`正常基线` 为浅翠绿底 `#dff6dd` + `#107c41` 边（由 `frontend/tests/frontend.test.ts` 的色相与 CIELAB $\Delta E$ 自动化测试守卫）。
- **图表随主题实时重绘**：`chart.ts` 通过 `getChartColors(theme)`、`getSourceColors(theme)`、`getRiskDomainChartColors(theme)`、`getGraphCategoryVisuals(theme)`、`chartFonts(theme)` 与 `chartTooltipStyle(theme)` 提供双主题配置；浅色 Tooltip 为 `rgba(255,255,255,0.88)` + `blur(20px)` + `#d1d1d1` 边框 + 轻阴影，面积图保持无渐变纯色浅洗。
- **双主题严格隔离**：`CHART_COLORS / SOURCE_COLORS / RISK_DOMAIN_CHART_COLORS / GRAPH_CATEGORY_VISUALS` 及默认函数参数指向当前 macOS 暗色毛玻璃色板；所有暗色专属样式限定在 `html[data-theme='dark']` / `dark:` 下，所有浅色云母 Fluent 样式限定在 `html[data-theme='light']` / `theme === 'light'` 下，互不泄漏。

## 5. 导出报告规范（Markdown / HTML 去 AI 味）
- **扁平文档版式，拒绝大屏套娃与装饰**：
  - HTML 报告使用中性深灰暗色屏幕阅读样式（`#1c1c1e` / `#2c2c2e` / `1px` 细线）与纯白深灰打印样式（`@media print`：`#ffffff` / `#201f1e` / `#d1d1d1`，隐私域使用 `#0078d4` / `#004578`，**严禁任何紫色/洋红**）；
  - 禁用渐变背景、`border-left`/`border-top` 彩色粗竖条/顶条、emoji（如 `🛡️`、`✅`、`🔴`、`🟣`、`⚪`）以及 `▍` / `◆` 等装饰伪元素；
  - HTML 全页最多 4 级字号（`24px` / `18px` / `14px` / `12px`，最小 `12px`）；事件块最多一层容器边框，表格直接置于背景并包裹 `.table-scroll` 确保手机 `390px` 零横向溢出。
- **中文直白、去重复、标准排版**：
  - 统一使用 `日志事件`（禁用 `归一化事件`），全部枚举值（来源、平台、批次状态、处置状态、严重等级、风险域、攻击阶段、研判来源）映射为中文，时间统一 `YYYY-MM-DD HH:MM:SS UTC`；
  - 证据日志按 `event_id` 全局去重；深度研判正文已含处置/加固建议时不再重复输出第二份内置建议清单；
  - Markdown 开启 `trim_blocks` / `lstrip_blocks`，表格表头与数据行之间、日志代码块行与行之间无多余空行，嵌在 `### 事件` 下的研判标题自动下移两级，删除无信息增量的「附录」套话。
