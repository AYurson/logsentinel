import type { Config } from 'tailwindcss';

/**
 * LogSentinel 双主题视觉令牌
 *
 * 所有颜色通过 CSS 变量（RGB 三元组）注入，使 Tailwind 的透明度修饰符
 * （如 `bg-surface/60`、`border-security-critical/40`）在深浅两套主题下都成立。
 * 深色文字与线条叠加各自的基础透明度；浅色变量为高对比瑞士印刷 / 墨水纸面风格。
 */
const token = (name: string) => `rgb(var(--c-${name}) / <alpha-value>)`;

const translucent = (name: string, opacity: string) =>
  `rgb(var(--c-${name}) / calc(var(--${opacity}-alpha, 1) * <alpha-value>))`;

const config: Config = {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  darkMode: 'class',
  theme: {
    extend: {
      colors: {
        canvas: token('canvas'),
        surface: {
          DEFAULT: token('surface'),
          sunken: token('surface-sunken'),
          raised: token('surface-raised'),
        },
        line: {
          DEFAULT: translucent('line', 'line'),
          strong: translucent('line-strong', 'strong'),
        },
        ink: {
          DEFAULT: translucent('ink', 'ink'),
          muted: translucent('ink-muted', 'muted'),
          faint: translucent('ink-faint', 'faint'),
        },
        security: {
          critical: token('security-critical'),
          high: token('security-high'),
        },
        privacy: {
          sensitive: token('privacy-sensitive'),
          magenta: token('privacy-magenta'),
        },
        baseline: token('baseline'),
        info: token('info'),
        caution: token('caution'),
        fg: {
          critical: token('fg-critical'),
          high: token('fg-high'),
          caution: token('fg-caution'),
          info: token('fg-info'),
          sensitive: token('fg-sensitive'),
          magenta: token('fg-magenta'),
          baseline: token('fg-baseline'),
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
