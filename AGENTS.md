# LogSentinel Agent Guidelines (`AGENTS.md`)

所有改动必须遵守 [DESIGN.md](./DESIGN.md) 与以下自动守卫规则表。

## 规则守卫表

| 规则 | 由什么拦住 |
|---|---|
| 双主题下相邻语义色不可混淆（`危急` vs `高危` 色相差 >= 25° 且 ΔE >= 20；`隐私侵犯` vs `正常基线` 色相差 >= 45° 且 ΔE >= 30）且严禁紫色/洋红（色相 250°–340°） | `cd frontend && npm test`（`adjacent semantic severity and domain tokens maintain unmistakable perceptual separation in both themes`） |
| 交差前跑通前后端测试与构建并附实景浏览器截图 | `cd frontend && npm test && npm run build` + `cd backend && ./.venv/bin/pytest -q` + 浏览器实景截图 |
