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

## 4. 浅色高对比模式（High-Contrast Swiss Editorial Light Mode）
- **切换与持久化**：顶栏批次选择器与后端状态之间提供「浅色 / 深色」单选按钮（Lucide `Sun` / `Moon`），即时切换并写入 `localStorage['logsentinel-theme']`；仅接受 `light | dark`，默认 `dark`。`index.html` 内联防闪烁脚本在首帧前同步 `data-theme`、`dark/light` class、`theme-color` 与 `color-scheme`，避免浅色闪烁。SSR / Node 测试环境安全回退深色。
- **纸面与墨线**：浅色画布为微暖纸白 `#F4F4F0`，卡片纯白 `#FFFFFF`，沉降区浅岩灰 `#EAEAE4`；主文字近黑 `#0A0A0C`，次级 `#3F3F46`，辅助 `#52525B`；卡片、输入框、表格与按钮使用 `#18181B` 锐利高对比边框（主卡片 1.5px），表格行分割 `#D4D4D8`。不使用模糊大阴影、渐变或毛玻璃装饰。
- **实心墨黑主操作**：浅色下 `.btn-primary` / `.btn-active` 为实心墨黑 `#0A0A0C` 底 + 纯白文字，悬停 `#27272A`；侧栏激活项为白底墨边卡片 + 墨黑左标与图标。破坏性操作保留高对比绯红语义。
- **高对比语义色与可区分徽章（全站严禁紫色 / 洋红）**：
  - 浅色色板：`security.critical #C81E1E`（fg `#991B1B`）、`security.high #D97706`（fg `#8F4B05`）、`caution #B59410`（fg `#6B5905`）、`privacy.sensitive #1D4ED8`（fg `#1E40AF`，钴蓝）、`privacy.magenta #0F5F73`（fg `#0B4A5A`，深青钢）、`baseline #15803D`（fg `#166534`，森绿）、`info #035388`（fg `#084280`）；
  - 浅色徽章按语义区分底色与边框：`危急` 为实心绯红底 `#B91C1C` + 纯白字/白点，`高危` 为暖琥珀浅底 `#FEF3C7` + 橙边 `#D97706`，`中危` 为淡黄底 `#FEFCE8` + 金边 `#B59410`；`安全威胁` 为淡红底 `#FEF2F2`、`隐私侵犯` 为钴蓝浅底 `#EFF6FF`、`正常基线` 为森绿浅底 `#F0FDF4`，彻底杜绝 `危急`/`高危` 或 `隐私侵犯`/`正常基线` 人眼混淆（由 `frontend/tests/frontend.test.ts` 的色相与 CIELAB $\Delta E$ 自动化测试守卫）。
- **图表随主题实时重绘**：`chart.ts` 通过 `getChartColors(theme)`、`getSourceColors(theme)`、`getRiskDomainChartColors(theme)`、`getGraphCategoryVisuals(theme)` 提供双主题色板；浅色坐标轴与标签接近墨黑、网格为清晰虚线，Tooltip 为纯白纸面 + `#18181B` 墨边且无深色阴影。关系图谱节点、连线、标签、图例与 Tooltip 同步切换。
- **双主题严格隔离**：`CHART_COLORS / SOURCE_COLORS / RISK_DOMAIN_CHART_COLORS / GRAPH_CATEGORY_VISUALS` 及默认函数参数指向当前 macOS 暗色毛玻璃色板；所有暗色专属毛玻璃、衬线标题、透明描边与侧栏宽度覆盖均限定在 `html[data-theme='dark']` / `dark:` 下，确保 `html[data-theme='light']` 的瑞士印刷高对比风格零泄漏。
