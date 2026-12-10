import type { Config } from 'tailwindcss';

/**
 * LogSentinel 深色 SOC 视觉令牌（Dark Mode Only）
 *
 * 取值严格对应 docs/architecture.md 9.1 节：
 * - 画布 / 卡片 / 边框 / 文字四级中性色；
 * - 风险域语义双色：security（红 / 橙）与 privacy（低饱和矿石青 / 柔和灰蓝，禁用紫色）互不混用；
 * - baseline（正常基线）与 info（信息级）只表达状态；
 * - fg.* 为深色表面上的高对比前景字色令牌（>= 9:1），避免各组件自行跨出令牌体系。
 */
const config: Config = {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  darkMode: 'class',
  theme: {
    extend: {
      colors: {
        canvas: '#090D16',
        surface: {
          DEFAULT: '#111827',
          sunken: '#0C121F',
          raised: '#161F31',
        },
        line: {
          DEFAULT: '#1F2937',
          strong: '#2C384B',
        },
        ink: {
          DEFAULT: '#F3F4F6',
          muted: '#9CA3AF',
          faint: '#7C8799',
        },
        security: {
          critical: '#F43F5E',
          high: '#F97316',
        },
        privacy: {
          sensitive: '#479A9E',
          magenta: '#6A8CAF',
        },
        baseline: '#10B981',
        info: '#38BDF8',
        caution: '#F59E0B',
        fg: {
          critical: '#FDA4B5',
          high: '#FDBA74',
          caution: '#FCD34D',
          info: '#7DD3FC',
          sensitive: '#8EC6C9',
          magenta: '#A3BDD4',
          baseline: '#6EE7B7',
        },
      },
      fontFamily: {
        sans: [
          'Inter',
          '"HarmonyOS Sans SC"',
          '"PingFang SC"',
          '"Microsoft YaHei"',
          '"Noto Sans CJK SC"',
          'system-ui',
          '-apple-system',
          '"Segoe UI"',
          'sans-serif',
        ],
        mono: [
          '"JetBrains Mono"',
          '"IBM Plex Mono"',
          '"SFMono-Regular"',
          '"Cascadia Mono"',
          'Menlo',
          'Consolas',
          '"Liberation Mono"',
          '"Noto Sans Mono CJK SC"',
          'monospace',
        ],
      },
      borderRadius: {
        DEFAULT: '0.375rem',
        md: '0.5rem',
        lg: '0.625rem',
      },
    },
  },
  plugins: [],
};

export default config;
