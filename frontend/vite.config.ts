import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

/** 后端 FastAPI 地址：Task A 的 `/api/v1/health` 与 Phase 3 的 REST / SSE 均挂在此端口。 */
const API_TARGET = 'http://127.0.0.1:8000';

/**
 * Vite 配置
 * - 开发与预览服务器都把 `/api` 反向代理到 FastAPI，前端代码里只写相对路径，
 *   部署为 FastAPI 静态托管（scripts/demo.sh 单端口模式）时无需改动。
 * - SSE（`/api/v1/stream/events`）走同一条代理规则：http-proxy 默认流式转发，不做缓冲。
 */
export default defineConfig({
  plugins: [react()],
  server: {
    host: '127.0.0.1',
    port: 5173,
    strictPort: true,
    proxy: {
      '/api': {
        target: API_TARGET,
        changeOrigin: true,
        timeout: 930_000,
        proxyTimeout: 930_000,
      },
      '/mcp': {
        target: API_TARGET,
        changeOrigin: true,
        timeout: 120_000,
        proxyTimeout: 120_000,
      },
    },
  },
  preview: {
    host: '127.0.0.1',
    port: 4173,
    proxy: {
      '/api': {
        target: API_TARGET,
        changeOrigin: true,
        timeout: 930_000,
        proxyTimeout: 930_000,
      },
      '/mcp': {
        target: API_TARGET,
        changeOrigin: true,
        timeout: 120_000,
        proxyTimeout: 120_000,
      },
    },
  },
  build: {
    target: 'es2020',
    sourcemap: false,
    chunkSizeWarningLimit: 900,
    rollupOptions: {
      output: {
        // ECharts（含 zrender）体积较大且更新频率低，单独拆包避免首屏脚本膨胀；
        // React 及其路由依赖归为同一分包，保证路由切换时不会重复加载运行时。
        manualChunks(id) {
          if (id.includes('node_modules/zrender')) {
            return 'zrender';
          }
          if (id.includes('node_modules/echarts')) {
            return 'echarts';
          }
          if (
            id.includes('node_modules/react') ||
            id.includes('node_modules/scheduler') ||
            id.includes('node_modules/@remix-run')
          ) {
            return 'react';
          }
          return undefined;
        },
      },
    },
  },
});
