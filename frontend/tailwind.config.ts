import type { Config } from 'tailwindcss';

/**
 * LogSentinel 深色 SOC 视觉令牌（Dark Mode Only）
 *
 * 取值严格对应 docs/architecture.md 9.1 节：
 * - 画布 / 卡片 / 边框 / 文字四级中性色；
 * - 风险域语义双色：security（红 / 橙）与 privacy（紫 / 洋红）互不混用；
 * - baseline（正常基线）与 info（信息级）只表达状态；
 * - caution 为派生色，仅用于 severity=medium，避免与 security.high 混淆。
 *
 * 字体不依赖网络字体（答辩需断网演示），按本机已安装字体回退。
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
          sensitive: '#A855F7',
          magenta: '#EC4899',
        },
        baseline: '#10B981',
        info: '#38BDF8',
        caution: '#F59E0B',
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
      fontSize: {
        '2xs': ['0.6875rem', { lineHeight: '1rem' }],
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
