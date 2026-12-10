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

## 3. 深色视觉基准与响应式纪律
- 保持 `canvas #090D16` / `surface #111827` + 1px `border-line`，无渐变装饰、无阴影堆叠，外圆角与内圆角层次协调，保持充足卡片内边距与行距。
- **禁止深色背景配紫色/洋红**：全站（品牌图标、导航与页面图标、隐私域语义色、ECharts 图表、关系图谱及导出 HTML 报告）一律禁用紫色与洋红系（`#A855F7` / `#D8B4FE` / `#EC4899` 等），隐私域改用低饱和矿石青（`#479A9E` / `#8EC6C9`）与柔和灰蓝（`#6A8CAF` / `#A3BDD4`），避免典型 AI 紫黑刺眼感。
- **页面图标低对比度克制化**：品牌图标不使用手绘红紫盾牌，改用 Lucide 图标库低对比度中性灰盾徽（含浏览器 favicon 统一灰蓝盾）；侧栏导航图标、页头与卡片功能图标统一采用低对比度中性灰阶（默认 `ink-faint`、悬停/激活 `ink-muted`），让视线聚焦在数据与告警内容本身。
- 语义色仅用于风险域、级别与状态；`.mono` 统一 `tabular-nums`，长串使用 `[overflow-wrap:anywhere]`；桌面 `1440px` 表格免滚动，手机 `390px` 全路由 0px 横向溢出。

## 4. 浅色高对比模式（High-Contrast Swiss Editorial Light Mode）
- **切换与持久化**：顶栏批次选择器与后端状态之间提供「浅色 / 深色」单选按钮（Lucide `Sun` / `Moon`），即时切换并写入 `localStorage['logsentinel-theme']`；仅接受 `light | dark`，默认 `dark`。`index.html` 内联防闪烁脚本在首帧前同步 `data-theme`、`dark/light` class、`theme-color` 与 `color-scheme`，避免浅色闪烁。SSR / Node 测试环境安全回退深色。
- **纸面与墨线**：浅色画布为微暖纸白 `#F4F4F0`，卡片纯白 `#FFFFFF`，沉降区浅岩灰 `#EAEAE4`；主文字近黑 `#0A0A0C`，次级 `#3F3F46`，辅助 `#52525B`；卡片、输入框、表格与按钮使用 `#18181B` 锐利高对比边框（主卡片 1.5px），表格行分割 `#D4D4D8`。不使用模糊大阴影、渐变或毛玻璃装饰。
- **实心墨黑主操作**：浅色下 `.btn-primary` / `.btn-active` 为实心墨黑 `#0A0A0C` 底 + 纯白文字，悬停 `#27272A`；侧栏激活项为白底墨边卡片 + 墨黑左标与图标。破坏性操作保留高对比绯红语义。
- **高对比矿石颜料语义色（全站严禁紫色 / 洋红）**：`security.critical #C81E1E`、`security.high #C2410C`、`privacy.sensitive #0F666C`、`privacy.magenta→#1E4E79`（深靛钢蓝替代）、`baseline #047857`、`info #035388`、`caution #A16207`；徽章采用白纸底 + 墨黑边 + 深色语义文字与圆点。禁止 `#A855F7 / #EC4899 / #D8B4FE` 等紫洋红。
- **图表随主题实时重绘**：`chart.ts` 通过 `getChartColors(theme)`、`getSourceColors(theme)`、`getRiskDomainChartColors(theme)`、`getGraphCategoryVisuals(theme)` 提供双主题色板；浅色坐标轴与标签接近墨黑、网格为清晰虚线，Tooltip 为纯白纸面 + `#18181B` 墨边且无深色阴影。关系图谱节点、连线、标签、图例与 Tooltip 同步切换。
- **深色基准不退化**：`CHART_COLORS / SOURCE_COLORS / RISK_DOMAIN_CHART_COLORS / GRAPH_CATEGORY_VISUALS` 及默认函数参数仍指向原深色值；`dark` 模式继续使用 `canvas #090D16 / surface #111827` 的低对比克制 SOC 观感。
